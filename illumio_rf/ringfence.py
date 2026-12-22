"""Application ringfencing: build a plan from traffic and add it to the draft policy.

  1. build_plan()  resolves labels, reads existing rule sets and traffic, and returns a plan dict
  2. optional: a person edits the plan JSON to drop rules before applying
  3. apply_plan()  adds the plan to the draft policy
"""

import datetime as _dt
import json
import re
from collections import defaultdict

from . import __version__
from .client import PCEError

PROTO_NAMES = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 51: "AH", 58: "ICMPv6", 112: "VRRP"}
# The PCE object limit total_services_per_rule is 40 soft and 50 hard; stay at the soft limit.
MAX_SERVICES_PER_RULE = 40
PROTO_NUMS = {"tcp": 6, "udp": 17, "icmp": 1, "icmpv6": 58}

# Rule types: allow = sec_rules, deny = deny_rules with override false,
#             override_deny = deny_rules with override true
RULE_TYPES = ("allow", "deny", "override_deny")
TYPE_LABELS = {"allow": "allow", "deny": "deny", "override_deny": "override deny"}


# --------------------------------------------------------------- helpers
def _utcnow():
    """The current time. Every date the tool writes comes from here."""
    return _dt.datetime.now(_dt.timezone.utc)


def _now_iso():
    return _utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")


DYNAMIC_PORT_MIN = 49152  # start of the dynamic and private port range


def provenance(days=None, use_traffic=True):
    """Text added to rule descriptions, e.g. illumio-rf v0.5.0 2026-12-16 / traffic 2026-11-11..2026-12-16 (35d)"""
    today = _utcnow()
    s = "illumio-rf v{} {}".format(__version__, today.strftime("%Y-%m-%d"))
    if use_traffic and days:
        start = today - _dt.timedelta(days=days)
        s += " / traffic {}..{} ({}d)".format(start.strftime("%Y-%m-%d"), today.strftime("%Y-%m-%d"), days)
    return s


def _days_ago_iso(days):
    t = _utcnow() - _dt.timedelta(days=days)
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def svc_str(s):
    if "href" in s:
        return s.get("name") or s["href"]
    proto = PROTO_NAMES.get(s.get("proto"), "protocol {}".format(s.get("proto")))
    if s.get("port") is None or (s.get("proto") not in (6, 17) and not s.get("port")):
        return proto  # the PCE records ICMP and other protocols without ports with port 0
    if s.get("to_port") and s["to_port"] != s["port"]:
        return "{}-{}/{}".format(s["port"], s["to_port"], proto)
    return "{}/{}".format(s["port"], proto)


def wl_labels(wl):
    """Return {key: label} for a workload or a flow endpoint workload."""
    out = {}
    for lb in (wl or {}).get("labels") or []:
        if lb.get("key"):
            out[lb["key"]] = lb
    return out


def _actor_str(a):
    if a.get("actors") == "ams":
        return "All Workloads"
    if "label" in a:
        lb = a["label"]
        return "{}{}={}".format("NOT " if a.get("exclusion") else "", lb.get("key", "?"),
                                lb.get("value", lb.get("href")))
    if "ip_list" in a:
        return "IP list:" + a["ip_list"].get("name", a["ip_list"].get("href", ""))
    if "workload" in a:
        return "workload:" + a["workload"].get("name", a["workload"].get("href", ""))
    return json.dumps(a, ensure_ascii=False)


def rule_summary(body, rule_type="allow"):
    src = " AND ".join(_actor_str(a) for a in body.get("consumers", [])) or "-"
    dst = " AND ".join(_actor_str(a) for a in body.get("providers", [])) or "-"
    svcs = ", ".join(svc_str(s) for s in body.get("ingress_services", []))
    scope = "(extra-scope)" if body.get("unscoped_consumers") else "(intra-scope)"
    return "[{}] {} -> {} : {} {}".format(TYPE_LABELS.get(rule_type, rule_type),
                                        src, dst, svcs, scope)


def _api_actor(a):
    """Drop display fields such as key and value and keep what the API needs."""
    if "label" in a:
        out = {"label": {"href": a["label"]["href"]}}
        if a.get("exclusion"):
            out["exclusion"] = True  # the PCE returns exclusion on label actors
        return out
    if "ip_list" in a:
        return {"ip_list": {"href": a["ip_list"]["href"]}}
    if "workload" in a:
        return {"workload": {"href": a["workload"]["href"]}}
    return dict(a)


def _api_service(s):
    if "href" in s:
        return {"href": s["href"]}
    return {k: s[k] for k in ("port", "to_port", "proto") if k in s}


_DEFAULT_RESOLVE = {"providers": ["workloads"], "consumers": ["workloads"]}


def _canon_rule(body, rule_type="allow", with_enabled=True):
    """What makes two rules the same: everything that changes which traffic they allow.

    with_enabled=False compares the rules as if both were enabled.
    """
    def actors(lst):
        return tuple(sorted(json.dumps(_api_actor(a), sort_keys=True) for a in lst or []))
    resolve = body.get("resolve_labels_as") or _DEFAULT_RESOLVE
    out = (actors(body.get("consumers")), actors(body.get("providers")),
           tuple(sorted(json.dumps(_api_service(s), sort_keys=True)
                        for s in body.get("ingress_services") or [])),
           bool(body.get("unscoped_consumers")), rule_type,
           tuple(sorted(resolve.get("providers") or [])), tuple(sorted(resolve.get("consumers") or [])),
           bool(body.get("sec_connect")), bool(body.get("stateless")), bool(body.get("machine_auth")))
    if with_enabled:
        out += (body.get("enabled", True) is not False,)
    return out


def _existing_rule_type(r):
    if "override" in r:
        return "override_deny" if r.get("override") else "deny"
    return "allow"


# ---------------------------------------------------- rule schema
def detect_rule_schema(client):
    """Guess the rule schema from the keys of existing draft rules.

    Returns "legacy" for providers/consumers, "new" for destinations/sources, or None.
    """
    for rs in client.rule_sets("draft"):
        for r in rs.get("rules") or []:
            if "consumers" in r:
                return "legacy"
            if "destinations" in r or "sources" in r:
                return "new"
    return None


UNSUPPORTED_SETTINGS = ("sec_connect", "stateless", "machine_auth")


def to_api_body(body, schema, rule_type="allow"):
    """Convert a plan rule, stored in the legacy format, to an API request body."""
    if rule_type not in RULE_TYPES:
        raise ValueError("Unknown rule type: {}".format(rule_type))
    out = {
        "enabled": body.get("enabled", True),
        "description": body.get("description", ""),
        "providers": [_api_actor(a) for a in body["providers"]],
        "consumers": [_api_actor(a) for a in body["consumers"]],
        "ingress_services": [_api_service(s) for s in body["ingress_services"]],
        "unscoped_consumers": bool(body.get("unscoped_consumers")),
        "resolve_labels_as": body.get("resolve_labels_as") or {
            "providers": ["workloads"], "consumers": ["workloads"]},
        "sec_connect": False,
        "stateless": False,
        "machine_auth": False,
    }
    if rule_type != "allow":
        # deny rules use override and do not take allow-only fields such as sec_connect
        for k in ("resolve_labels_as", "sec_connect", "stateless", "machine_auth"):
            out.pop(k)
        out["override"] = rule_type == "override_deny"
    if schema == "legacy":
        return out
    raise ValueError("Unknown rule schema: {}".format(schema))


# ----------------------------------------------------------- planning
def resolve_scope(client, app, env=None, app_key="app", env_key="env"):
    app_lb = client.find_label(app_key, app)
    if not app_lb:
        raise PCEError("Label not found: {}={}".format(app_key, app))
    env_lb = None
    if env:
        env_lb = client.find_label(env_key, env)
        if not env_lb:
            raise PCEError("Label not found: {}={}".format(env_key, env))
    return app_lb, env_lb


def resolve_scope_labels(client, app, env=None, loc=None, app_key="app", env_key="env", loc_key="loc"):
    """Return the scope labels as a list in the order app, env, loc."""
    app_lb, env_lb = resolve_scope(client, app, env, app_key, env_key)
    loc_lb = None
    if loc:
        loc_lb = client.find_label(loc_key, loc)
        if not loc_lb:
            raise PCEError("Label not found: {}={}".format(loc_key, loc))
    return [lb for lb in (app_lb, env_lb, loc_lb) if lb]


def _lbl_actor(lb):
    return {"label": {"href": lb["href"], "key": lb.get("key"), "value": lb.get("value")}}


def analyze_flows(flows, scope_labels, direction="in", group_keys=("app", "env", "role"),
                  role_key="role", exclude_ports=(), min_connections=1, max_port=None):
    """Group flows of the scope by peer and by the role on our side.

    scope_labels: {key: href} of the scope
    group_keys  : label keys that identify a peer
    role_key    : role label key on our side, or None to ignore roles on our side
    direction   : in means the peer is the source, out means the peer is the destination
    Returns a dict with intra, groups, unlabeled_ips, unlabeled_workloads, high_ports,
    peer_workloads and peer_ips.
    """
    me_side, peer_side = ("dst", "src") if direction == "in" else ("src", "dst")
    intra = defaultdict(int)
    intra_dec = defaultdict(int)
    intra_svc_dec = defaultdict(int)
    skipped = defaultdict(int)  # reason -> flows left out, for the notes
    groups = {}
    unlabeled_ips = defaultdict(lambda: defaultdict(int))
    unlabeled_wls = defaultdict(lambda: defaultdict(int))
    high_ports = defaultdict(int)
    peer_wls = {}   # (workload href, our role href) -> {"workload", "me_role", "services"}
    peer_ips = {}   # (IP, our role href) -> {"ip", "me_role", "services"}

    def in_scope(labels):
        return all(labels.get(k, {}).get("href") == h for k, h in scope_labels.items())

    for f in flows:
        me_labels = wl_labels((f.get(me_side) or {}).get("workload"))
        if not in_scope(me_labels):
            # such as traffic to a virtual service, or a workload whose labels changed
            skipped["not_scope"] += 1
            continue
        svc = f.get("service") or {}
        proto = svc.get("proto")
        port = svc.get("port")
        if proto is None:
            skipped["no_proto"] += 1
            continue
        if port is not None and port in exclude_ports:
            skipped["excluded"] += 1
            continue
        if port is None and proto in (6, 17):
            # a rule without a port would allow every TCP or UDP port
            skipped["no_port"] += 1
            continue
        if port == 0 and proto in (6, 17):
            # port 0 is not used by normal traffic, often IP fragments. Count it only
            high_ports[(0, proto)] += int(f.get("num_connections") or 1)
            continue
        if max_port and port is not None and proto in (6, 17) and port > max_port:
            # replies such as UDP responses show up as flows to high ports. Count them only
            high_ports[(port, proto)] += int(f.get("num_connections") or 1)
            continue
        skey = (port if proto in (6, 17) else None, proto)
        conns = int(f.get("num_connections") or 1)
        peer = f.get(peer_side) or {}
        pwl = peer.get("workload")
        if pwl:
            plabels = wl_labels(pwl)
            if in_scope(plabels):
                intra[skey] += conns
                intra_dec[f.get("policy_decision", "unknown")] += conns
                intra_svc_dec[(skey, f.get("policy_decision", "unknown"))] += conns
                continue
            chosen = [plabels[k] for k in group_keys if k in plabels]
            me_role = me_labels.get(role_key) if role_key else None
            if not chosen:
                unlabeled_wls[pwl.get("hostname") or pwl.get("name") or pwl.get("href")][skey] += conns
                pk = (pwl.get("href"), me_role["href"] if me_role else None)
                p = peer_wls.setdefault(pk, {"workload": {"href": pwl.get("href"),
                                                          "name": pwl.get("hostname") or pwl.get("name")},
                                             "me_role": me_role, "services": defaultdict(int),
                                             "decisions": defaultdict(int)})
                p["services"][skey] += conns
                p["decisions"][f.get("policy_decision", "unknown")] += conns
                continue
            gk = (tuple(lb["href"] for lb in chosen), me_role["href"] if me_role else None)
            g = groups.setdefault(gk, {"labels": chosen, "me_role": me_role,
                                       "services": defaultdict(int),
                                       "decisions": defaultdict(int), "svc_dec": defaultdict(int)})
            g["services"][skey] += conns
            g["decisions"][f.get("policy_decision", "unknown")] += conns
            g["svc_dec"][(skey, f.get("policy_decision", "unknown"))] += conns
        else:
            unlabeled_ips[peer.get("ip", "?")][skey] += conns
            me_role = me_labels.get(role_key) if role_key else None
            pk = (peer.get("ip", "?"), me_role["href"] if me_role else None)
            p = peer_ips.setdefault(pk, {"ip": peer.get("ip", "?"), "me_role": me_role, "fqdn": None,
                                         "services": defaultdict(int), "decisions": defaultdict(int),
                                         "svc_dec": defaultdict(int)})
            p["fqdn"] = p["fqdn"] or peer.get("fqdn")
            p["services"][skey] += conns
            p["decisions"][f.get("policy_decision", "unknown")] += conns
            p["svc_dec"][(skey, f.get("policy_decision", "unknown"))] += conns

    for g in groups.values():
        kept = {k: v for k, v in g["services"].items() if v >= min_connections}
        skipped["few"] += len(g["services"]) - len(kept)
        g["services"] = kept
    kept = {k: v for k, v in intra.items() if v >= min_connections}
    skipped["few"] += len(intra) - len(kept)
    intra = kept
    groups = {k: g for k, g in groups.items() if g["services"]}
    return {"intra": intra, "intra_decisions": dict(intra_dec), "intra_svc_dec": dict(intra_svc_dec),
            "skipped": dict(skipped), "groups": groups,
            "unlabeled_ips": {k: dict(v) for k, v in unlabeled_ips.items()},
            "unlabeled_workloads": {k: dict(v) for k, v in unlabeled_wls.items()},
            "high_ports": dict(high_ports),
            "peer_workloads": list(peer_wls.values()), "peer_ips": list(peer_ips.values())}


def _ip_ranges(il):
    """Return the IP list ranges as (included networks, excluded networks)."""
    import ipaddress
    inc, exc = [], []
    for r in il.get("ip_ranges") or []:
        try:
            if r.get("to_ip"):
                lo = ipaddress.ip_address(r["from_ip"])
                hi = ipaddress.ip_address(r["to_ip"])
                nets = list(ipaddress.summarize_address_range(lo, hi))
            else:
                nets = [ipaddress.ip_network(r["from_ip"], strict=False)]
        except (ValueError, KeyError, TypeError):
            continue
        (exc if r.get("exclusion") else inc).extend(nets)
    return inc, exc


class IPListMatcher:
    """Find the IP list that allows the fewest addresses among those that contain an address.

    A rule with an IP list allows every address in the list, so lists are compared by everything they
    allow, not by the range that holds the address. Lists that cover every IPv4 or every IPv6 address,
    such as 'Any (0.0.0.0/0 and ::/0)' or one made of 0.0.0.0/1 and 128.0.0.0/1, are left out:
    a rule with such a list would allow traffic from or to anywhere.
    A list that also holds FQDNs allows those names too, so it is chosen only when no list without
    FQDNs holds the address.
    """

    def __init__(self, ip_lists):
        import ipaddress
        self._ip = ipaddress.ip_address
        self.lists = []
        self.fqdn_lists = []  # (IP list, its FQDN patterns)
        for il in ip_lists:
            names = [str(f.get("fqdn") or "").lower() for f in il.get("fqdns") or [] if f.get("fqdn")]
            if names:
                self.fqdn_lists.append((il, names))
            inc, exc = _ip_ranges(il)
            if not inc:
                continue
            merged = {v: list(ipaddress.collapse_addresses([n for n in inc if n.version == v])) for v in (4, 6)}
            if any(n.prefixlen == 0 for nets in merged.values() for n in nets):
                continue
            self.lists.append((il, inc, exc, (bool(names), self._size(merged, exc))))

    @staticmethod
    def _size(merged, exc):
        """How many addresses the list allows: its ranges without the excluded ones."""
        import ipaddress
        total = 0
        for v, nets in merged.items():
            total += sum(n.num_addresses for n in nets)
            for e in ipaddress.collapse_addresses([x for x in exc if x.version == v]):
                for n in nets:
                    if e.subnet_of(n):
                        total -= e.num_addresses
                    elif n.subnet_of(e):
                        total -= n.num_addresses
        return total

    def match(self, ip):
        try:
            a = self._ip(ip)
        except ValueError:
            return None
        best, size = None, None
        for il, inc, exc, s in self.lists:
            if any(a.version == n.version and a in n for n in exc):
                continue
            if not any(a.version == n.version and a in n for n in inc):
                continue
            if size is None or s < size or (s == size and il.get("name", "") < best.get("name", "")):
                best, size = il, s
        return best

    def fqdn_match(self, fqdn):
        """The IP lists whose FQDNs match the name, such as *.example.com for api.example.com."""
        import fnmatch
        name = (fqdn or "").lower().rstrip(".")
        if not name:
            return []
        return sorted({il.get("name") or il.get("href") for il, pats in self.fqdn_lists
                       if any(fnmatch.fnmatchcase(name, p.rstrip(".")) for p in pats)})


def _svc_list(svc_counts):
    """Turn observed (port, proto) pairs into rule services, merging consecutive ports into ranges."""
    out = []
    for (port, proto) in sorted(svc_counts, key=lambda x: (x[1] or 0, x[0] or 0)):
        last = out[-1] if out else None
        if (port is not None and last and last["proto"] == proto and "port" in last
                and last.get("to_port", last["port"]) + 1 == port):
            last["to_port"] = port
            continue
        s = {"proto": proto}
        if port is not None:
            s["port"] = port
        out.append(s)
    return out


def _dec_by_svc(svc_dec):
    """{(service key, decision): n} -> {'443/TCP': {'allowed': n}} for the evidence."""
    out = {}
    for (skey, d), v in sorted(svc_dec.items(), key=lambda kv: ((kv[0][0][1] or 0), (kv[0][0][0] or 0))):
        name = svc_str({"port": skey[0], "proto": skey[1]})
        out.setdefault(name, {})
        out[name][d] = out[name].get(d, 0) + v
    return out


def _split_evidence(evidence, parts):
    """Give each part of a split rule only the evidence for its own services."""
    def names(part):
        out = set()
        for x in part:
            if x.get("port") is not None:
                for p in range(x["port"], x.get("to_port", x["port"]) + 1):
                    out.add(svc_str({"port": p, "proto": x.get("proto")}))
        return out
    covers = [names(part) for part in parts]
    # services without ports, such as ICMP, go with the part that holds a service object
    rest = next((i for i, part in enumerate(parts) if any("href" in x for x in part)), 0)
    total = len(evidence.get("services") or {})
    out = []
    for i in range(len(parts)):
        ev = dict(evidence, ports_before_split=total)
        for field in ("services", "decisions_by_service"):
            if isinstance(evidence.get(field), dict):
                ev[field] = {k: v for k, v in evidence[field].items()
                             if k in covers[i] or (i == rest and not any(k in c for c in covers))}
        if isinstance(ev.get("decisions_by_service"), dict):
            dec = defaultdict(int)
            for counts in ev["decisions_by_service"].values():
                for d, v in counts.items():
                    dec[d] += v
            ev["policy_decisions"] = dict(dec)
        out.append(ev)
    return out


def _is_high(svc_text):
    """'51515/TCP' -> True. Services in the evidence are written as svc_str makes them."""
    head = svc_text.split("/")[0].split("-")[0]
    return head.isdigit() and int(head) >= DYNAMIC_PORT_MIN


def _svc_evidence(svc_counts):
    keys = sorted(svc_counts, key=lambda x: (x[1] or 0, x[0] or 0))
    return {svc_str({"port": p, "proto": pr}): svc_counts[(p, pr)] for p, pr in keys}


def parse_service_spec(spec):
    """'443/tcp,8443/tcp,icmp' -> [{'port': 443, 'proto': 6}, ...]. 'all' or empty -> None."""
    if not spec or spec.strip().lower() in ("all", "any"):
        return None
    out = []
    for part in spec.split(","):
        part = part.strip().lower()
        if not part:
            continue
        if "/" in part:
            port, proto = part.split("/", 1)
        elif part in PROTO_NUMS:
            port, proto = None, part
        else:
            port, proto = part, "tcp"
        if proto not in PROTO_NUMS:
            raise ValueError("Unknown protocol: " + part)
        s = {"proto": PROTO_NUMS[proto]}
        if port:
            if "-" in port:
                lo, hi = port.split("-", 1)
                s["port"], s["to_port"] = int(lo), int(hi)
            else:
                s["port"] = int(port)
        out.append(s)
    return out


def _label_hrefs(actors):
    return {a["label"]["href"] for a in actors if "label" in a}


def _labels_desc(lbs):
    return ",".join("{}={}".format(lb["key"], lb["value"]) for lb in lbs)


def _find_ruleset(client, name):
    for rs in client.rule_sets("draft", name=name):
        if rs.get("name") == name:
            return rs
    return None


def _pending_delete(obj):
    """True if the draft deletes the object: it goes away when the draft is provisioned."""
    return (obj or {}).get("update_type") == "delete"


def _existing_rules(client, rs, notes):
    """(rule, type) for every allow and deny rule in the rule set. Rules the draft deletes are left out."""
    out = [(r, "allow") for r in rs.get("rules") or []]
    if "deny_rules" in rs:
        # the rule set already includes deny_rules, so no extra request is needed
        out += [(r, _existing_rule_type(r)) for r in rs.get("deny_rules") or []]
    else:
        try:
            out += [(r, _existing_rule_type(r)) for r in client.deny_rules(rs["href"])]
        except PCEError as e:
            notes.append("Could not read the deny rules of {}. Duplicates are checked against allow rules only: {}"
                         .format(rs.get("name"), e))
    return [(r, t) for r, t in out if not _pending_delete(r)]


def _existing_canon(client, rs, notes):
    return {_canon_rule(r, t) for r, t in _existing_rules(client, rs, notes)}


def _scope_key(scope):
    """Turn one rule set scope, a list of label actors, into a set of label hrefs."""
    out = set()
    for a in scope or []:
        if "label" not in a or a.get("exclusion"):
            return None  # skip scopes with label groups or exclusions
        out.add(a["label"]["href"])
    return frozenset(out)


def _find_ruleset_by_scope(all_rulesets, label_hrefs):
    """Find rule sets that have a scope of exactly label_hrefs, alone or among other scopes."""
    want = frozenset(label_hrefs)
    hits = [rs for rs in all_rulesets
            if any(_scope_key(sc) == want for sc in rs.get("scopes") or [])]
    hits.sort(key=lambda rs: rs.get("name") or "")
    return hits


def _scope_matches(rs, label_hrefs):
    """True if the rule set has exactly one scope and it is exactly label_hrefs.

    A rule in a rule set applies to every scope of the rule set, so a rule set with more scopes
    would apply the rules to those scopes as well.
    """
    scopes = rs.get("scopes") or [[]]
    return len(scopes) == 1 and _scope_key(scopes[0]) == frozenset(label_hrefs)


def _scope_text(rs, client=None):
    """Scopes of a rule set as text, such as app=CRM AND env=Prod / app=CRM AND env=Dev."""
    names_by_href = {}
    if client is not None:
        try:
            names_by_href = {lb["href"]: "{}={}".format(lb.get("key"), lb.get("value"))
                             for lb in client.labels()}
        except PCEError:
            pass
    parts = []
    for sc in rs.get("scopes") or [[]]:
        names = [_actor_str(a) if "label" not in a or "value" in a["label"]
                 else names_by_href.get(a["label"]["href"], a["label"]["href"]) for a in sc]
        parts.append(" AND ".join(names) or "All")
    return " / ".join(parts)


def _scan_ports(evidence):
    """Ports used by one peer, which the scan check compares with the threshold.

    For a rule of an IP list this is the most ports one IP address used, not all of them together.
    """
    ev = evidence or {}
    if ev.get("no_scan_check"):
        return 0
    if ev.get("scan_ports") is not None:
        return ev["scan_ports"]
    return ev.get("ports_before_split") or len(ev.get("services") or {})


def _merge_evidence(into, other):
    if other.get("peer_ips"):
        into["peer_ips"] = sorted(set(into.get("peer_ips") or []) | set(other["peer_ips"]))
    for field in ("services", "policy_decisions"):
        if isinstance(into.get(field), dict) and isinstance(other.get(field), dict):
            for k, v in other[field].items():
                into[field][k] = into[field].get(k, 0) + v
    if isinstance(into.get("decisions_by_service"), dict) and isinstance(other.get("decisions_by_service"), dict):
        for k, counts in other["decisions_by_service"].items():
            mine = into["decisions_by_service"].setdefault(k, {})
            for d, v in counts.items():
                mine[d] = mine.get(d, 0) + v


class PolicyConflict(PCEError):
    """A policy with the planned name exists but its scope is different."""


class PlanBuilder:
    """Builds a plan that can span several rule sets."""

    def __init__(self, client, app_key="app", env_key="env", role_key="role", use_role=True,
                 loc_key=None):
        self.client = client
        self.app_key, self.env_key, self.role_key = app_key, env_key, role_key
        self.loc_key = loc_key  # when set, peers' loc labels go into the rules
        self.use_role = use_role
        self.notes = []
        self.provenance = ""  # tool, date and traffic period added to rule descriptions
        self.scan_threshold = 100  # peers with this many ports get a disabled rule
        self.rules = []
        self.rulesets = {}
        self._rs_objs = {}
        self._all_rs = client.rule_sets("draft")
        self._cache = {}

    # -- shared objects
    def all_services(self):
        if "all" not in self._cache:
            self._cache["all"] = {"href": self.client.all_services_href(), "name": "All Services"}
        return self._cache["all"]

    def proto_service(self, proto):
        """Find an existing service for a protocol without ports, such as ICMP.

        The PCE rejects inline services without a port, such as {"proto": 1}, with HTTP 406,
        so these protocols are added through a service. For ICMP a service that holds both
        ICMP and ICMPv6 also matches. Returns None if nothing fits.
        """
        key = "proto:{}".format(proto)
        if key not in self._cache:
            ok = {proto} | ({1, 58} if proto in (1, 58) else set())
            best = None
            for s in self.client.services():
                ports = s.get("service_ports") or []
                if not ports or s.get("windows_services"):
                    continue
                if any(p.get("port") is not None or p.get("icmp_type") is not None
                       or p.get("proto") not in ok for p in ports):
                    continue
                if proto not in {p.get("proto") for p in ports}:
                    continue
                rank = (len(ports), s.get("name") or "")
                if best is None or rank < best[0]:
                    best = (rank, {"href": s["href"], "name": s.get("name")})
            self._cache[key] = best[1] if best else None
        return self._cache[key]

    # -- rule sets
    def _existing_for(self, name, label_hrefs):
        """The existing policy with this name, if its only scope is exactly label_hrefs.

        Raises PolicyConflict if a policy with this name has another scope or several scopes.
        """
        rs = next((x for x in self._all_rs if x.get("name") == name), None)
        if rs and _pending_delete(rs):
            raise PolicyConflict("The policy '{}' is deleted in the draft, so rules added to it would go away "
                                 "when the draft is provisioned. Revert the deletion in Draft View first."
                                 .format(name))
        if rs and not _scope_matches(rs, label_hrefs):
            raise PolicyConflict("The policy '{}' exists, but its scope is {}. The tool adds rules only to a "
                                 "policy whose only scope is exactly the planned one."
                                 .format(name, _scope_text(rs, self.client)))
        if rs and rs.get("enabled") is False:
            self.notes.append("The policy '{}' is disabled, so its rules do not take effect. Enable it on the PCE "
                              "before you provision, or the traffic stays blocked under Full Enforcement."
                              .format(name))
        return rs

    def add_named_ruleset(self, key, name, scopes, description, role):
        label_hrefs = [a["label"]["href"] for a in scopes[0] if "label" in a]
        rs = self._existing_for(name, label_hrefs)
        self.rulesets[key] = {"name": name, "description": description, "scopes": scopes,
                              "existing_href": rs["href"] if rs else None, "role": role}
        self._rs_objs[key] = rs
        return key

    def app_ruleset(self, lbs):
        """Key of the policy "app | env" for these labels: the existing one, or a new one.

        An existing policy is used only if it has that name and its only scope is exactly these labels.
        """
        hrefs = [lb["href"] for lb in lbs]
        key = "app:" + "|".join(sorted(hrefs))
        if key in self.rulesets:
            return key
        name = " | ".join(lb["value"] for lb in lbs)
        rs = self._existing_for(name, hrefs)
        others = [h["name"] for h in _find_ruleset_by_scope(self._all_rs, hrefs) if h is not rs]
        if others:
            self.notes.append("Other policies also cover {}: {}. The tool uses only '{}'. Check that their "
                              "rules do not overlap.".format(_labels_desc(lbs), ", ".join(others), name))
        self.rulesets[key] = {
            "name": name,
            "description": "[illumio-rf] application policy for " + _labels_desc(lbs),
            "scopes": [[{"label": {"href": h}} for h in hrefs]],
            "existing_href": rs["href"] if rs else None,
            "role": "application", "scope_desc": _labels_desc(lbs),
        }
        self._rs_objs[key] = rs
        return key

    # -- rules
    def add(self, rs_key, direction, rule_type, kind, body, evidence=None):
        svcs, dropped = [], []
        for s in body.get("ingress_services") or []:
            if "href" in s or s.get("port") is not None:
                svcs.append(s)
                continue
            obj = self.proto_service(s.get("proto"))
            if obj:
                if obj not in svcs:
                    svcs.append(obj)
            else:
                dropped.append(svc_str(s))
        if dropped:
            self.notes.append("No service found for {}, so it was left out of: {}. "
                              "Create a service on the PCE and add it.".format(
                                  ", ".join(dropped), body.get("description", "")[:60]))
            evidence = dict(evidence or {}, dropped_services=dropped)
        body = dict(body, ingress_services=svcs)
        if not svcs:
            return
        high = [x for x in svcs if (x.get("port") or 0) >= DYNAMIC_PORT_MIN]
        scan = self.scan_threshold and _scan_ports(evidence) >= self.scan_threshold
        if high and len(high) < len(svcs) and not scan:
            # ports 49152+ are often replies: keep them in a rule of their own, so a person can drop it
            def ev_part(want_high):
                ev = dict(evidence or {})
                if isinstance(ev.get("services"), dict):
                    ev["services"] = {k: v for k, v in ev["services"].items()
                                      if _is_high(k) == want_high}
                by_svc = ev.get("decisions_by_service")
                if isinstance(by_svc, dict):
                    by_svc = {k: v for k, v in by_svc.items() if _is_high(k) == want_high}
                    ev["decisions_by_service"] = by_svc
                    dec = defaultdict(int)
                    for counts in by_svc.values():
                        for d, v in counts.items():
                            dec[d] += v
                    ev["policy_decisions"] = dict(dec)
                return ev
            low = [x for x in svcs if x not in high]
            self.add(rs_key, direction, rule_type, kind, dict(body, ingress_services=low), ev_part(False))
            self.add(rs_key, direction, rule_type, kind,
                     dict(body, ingress_services=high,
                          description="{} (ports {}+)".format(body.get("description") or "", DYNAMIC_PORT_MIN)),
                     ev_part(True))
            return
        if len(svcs) > MAX_SERVICES_PER_RULE:
            # the PCE refuses a rule with too many services (object limit total_services_per_rule)
            parts = [svcs[i:i + MAX_SERVICES_PER_RULE] for i in range(0, len(svcs), MAX_SERVICES_PER_RULE)]
            self.notes.append("A rule with {} services was split into {} rules, because the PCE allows only "
                              "a limited number of services in one rule: {}".format(
                                  len(svcs), len(parts), (body.get("description") or "")[:60]))
            evs = _split_evidence(evidence or {}, parts)
            for i, part in enumerate(parts, 1):
                self._add_resolved(rs_key, direction, rule_type, kind,
                                   dict(body, ingress_services=part, description="{} (part {}/{})".format(
                                       body.get("description") or "", i, len(parts))),
                                   dict(evs[i - 1], part="{}/{}".format(i, len(parts))))
            return
        self._add_resolved(rs_key, direction, rule_type, kind, body, evidence)

    def _add_resolved(self, rs_key, direction, rule_type, kind, body, evidence):
        svcs = body["ingress_services"]
        if self.provenance and body.get("description"):
            body = dict(body, description="{} | {}".format(body["description"], self.provenance))
        nports = _scan_ports(evidence)
        if self.scan_threshold and nports >= self.scan_threshold:
            # add the rule disabled so a person can decide on the PCE
            body = dict(body, enabled=False,
                        description="[scan?] " + (body.get("description") or ""))
            evidence = dict(evidence, scan_suspect=True, distinct_services=nports)
        summary = rule_summary(body, rule_type)
        dyn = sorted({p for s in svcs if s.get("port") is not None
                      for p in (s["port"], s.get("to_port", s["port"])) if p >= DYNAMIC_PORT_MIN})
        if dyn and body.get("enabled") is not False:
            # often replies or traffic recorded in the wrong direction: ask a person to check
            evidence = dict(evidence or {}, dynamic_ports=True)
            summary = "[check: ports {}+] ".format(DYNAMIC_PORT_MIN) + summary
        ev = evidence or {}
        if (ev.get("policy_decisions") or {}).get("blocked"):
            # the PCE blocked this traffic: the rule would open it
            evidence = dict(ev, was_blocked=True)
            summary = "[check: was blocked] " + summary
        if ev.get("no_role_label"):
            # the peer has no role label, so the rule allows every role of its app
            summary = "[check: no role label] " + summary
        if body.get("enabled") is False:
            summary = "[disabled: possible scan, {} ports] ".format(nports) + summary
        self.rules.append({"id": "", "ruleset": rs_key, "direction": direction, "type": rule_type,
                           "kind": kind, "summary": summary,
                           "evidence": evidence or {}, "body": body})

    def role_actor(self, lb):
        return [_lbl_actor(lb)] if (self.use_role and lb) else [{"actors": "ams"}]

    def peer_actors(self, lbs):
        """Actors for the peer inside the peer's rule set: its loc and role labels, or All Workloads."""
        keys = [k for k in (self.loc_key, self.role_key if self.use_role else None) if k]
        acts = [_lbl_actor(lb) for k in keys for lb in lbs if lb["key"] == k]
        return acts or [{"actors": "ams"}]

    def split_app_env_role(self, lbs):
        app_env = [lb for lb in lbs if lb["key"] in (self.app_key, self.env_key)]
        role = next((lb for lb in lbs if lb["key"] == self.role_key), None)
        return app_env, role

    # -- finishing
    def finish(self, main_key=None):
        have, disabled = {}, {}
        for k, rs in self._rs_objs.items():
            existing = _existing_rules(self.client, rs, self.notes) if rs else []
            have[k] = {_canon_rule(r, t) for r, t in existing}
            disabled[k] = {_canon_rule(r, t, with_enabled=False) for r, t in existing
                           if r.get("enabled") is False}
        merged, seen = [], {}
        for r in self.rules:
            c = (r["ruleset"],) + _canon_rule(r["body"], r["type"])
            if c in seen:
                # duplicate within the plan, such as two IP addresses of one IP list that used the same
                # ports: keep one rule and the evidence of both
                _merge_evidence(seen[c]["evidence"], r.get("evidence") or {})
                continue
            seen[c] = r
            merged.append(r)
        before = len(merged)
        self.rules = [r for r in merged
                      if _canon_rule(r["body"], r["type"]) not in have.get(r["ruleset"], set())]
        if before != len(self.rules):
            self.notes.append("Left out {} rules that already exist.".format(before - len(self.rules)))
        for r in self.rules:
            if r["body"].get("enabled", True) is not False and \
                    _canon_rule(r["body"], r["type"], with_enabled=False) in disabled.get(r["ruleset"], set()):
                r["summary"] = "[check: same as a disabled rule] " + r["summary"]
                self.notes.append("The policy {} has a disabled rule that is the same as: {}. The apply command "
                                  "adds an enabled rule. Keep one of them.".format(
                                      self.rulesets[r["ruleset"]]["name"], r["body"].get("description", "")[:60]))
        used = [k for k in self.rulesets if k != main_key and any(r["ruleset"] == k for r in self.rules)]
        order = {k: i for i, k in enumerate([main_key] + used)}
        self.rules.sort(key=lambda r: order.get(r["ruleset"], 99))
        for n, r in enumerate(self.rules, start=1):
            r["id"] = str(n)
        self.rulesets = {k: v for k, v in self.rulesets.items() if k == main_key or k in used}


def _manual_items(an, direction):
    """With --no-traffic-allow: every peer outside the app, in the same form as the other review items."""
    side = "source" if direction == "inbound" else "destination"
    out = []

    def item(kind, peer, svcs, hint, **extra):
        out.append(dict({"direction": direction, "kind": kind, "peer": peer, "services": _svc_evidence(svcs),
                         "connections": sum(svcs.values()), "hint": hint}, **extra))
    for g in sorted(an["groups"].values(), key=lambda g: _labels_desc(g["labels"])):
        item("workload", _labels_desc(g["labels"]), g["services"],
             "No rule was made because of --no-traffic-allow. Add a rule by hand if the traffic is needed.")
    for host, svcs in sorted(an["unlabeled_workloads"].items()):
        item("workload", host, svcs,
             "The {} workload has no labels. Label it, then run the plan command again.".format(side))
    for ip, svcs in sorted(an["unlabeled_ips"].items(), key=lambda kv: (-sum(kv[1].values()), kv[0])):
        item("address", ip, svcs,
             "No rule was made because of --no-traffic-allow. Add a rule by hand if the traffic is needed.")
    return out


def build_plan(client, app, env=None, days=35, use_traffic=True, ruleset_name=None,
               app_key="app", env_key="env", role_key="role", use_role=True,
               exclude_ports=(), min_connections=1, intra_mode="all", max_results=100000,
               pce_url="", direction="both", allow_from_traffic=True, max_port=None,
               scan_threshold=100, loc=None, loc_key="loc"):
    """Build a ringfencing plan of allow rules. Only reads from the PCE.

      1. allow traffic inside the app with All Services
      2. allow observed traffic to and from other peers
         - inbound rules go into the target app's rule set
         - outbound rules to another app go into that app's rule set
      3. a person reviews the draft, provisions it and moves the workloads to Full Enforcement
    """
    scope_lbs = resolve_scope_labels(client, app, env, loc, app_key, env_key, loc_key)
    scope_labels = {lb["key"]: lb["href"] for lb in scope_lbs}
    pb = PlanBuilder(client, app_key, env_key, role_key, use_role, loc_key if loc else None)
    pb.provenance = provenance(days, use_traffic)
    pb.scan_threshold = scan_threshold
    try:
        if ruleset_name:
            main = pb.add_named_ruleset("main", ruleset_name,
                                        [[{"label": {"href": lb["href"]}} for lb in scope_lbs]],
                                        "[illumio-rf] application ringfence for " + _labels_desc(scope_lbs),
                                        "application")
        else:
            main = pb.app_ruleset(scope_lbs)
    except PolicyConflict as e:
        raise PolicyConflict("{} Rename that policy, or choose another name with --ruleset-name.".format(e))
    if pb.rulesets[main]["existing_href"]:
        pb.notes.append("Rules go into the existing policy '{}'.".format(pb.rulesets[main]["name"]))

    wls = client.workloads([lb["href"] for lb in scope_lbs])
    if not wls:
        pb.notes.append("No workloads match the scope. Check the labels.")
    if wls and not any(_is_managed(w) for w in wls):
        pb.notes.append("Every workload in the scope is unmanaged and cannot be enforced. "
                        "The rules take effect only on the peers' side.")
    if use_role and wls and any(role_key not in wl_labels(w) for w in wls):
        pb.notes.append("Some workloads have no role label. They are covered by All Workloads in the scope.")

    group_keys = (app_key, env_key) + ((loc_key,) if loc else ()) + ((role_key,) if use_role else ())
    me_role_key = role_key if use_role else None
    scope_q = [[{"label": {"href": h}} for h in scope_labels.values()]]
    an_in = an_out = None
    if use_traffic:
        start, end = _days_ago_iso(days), _now_iso()
        if direction in ("in", "both") or intra_mode == "observed":
            flows = client.traffic_query([[]], scope_q, start, end, max_results=max_results,
                                         query_name="illumio-rf inbound")
            if len(flows) >= max_results:
                pb.notes.append("Inbound traffic hit the limit of {} flows.".format(max_results))
            an_in = analyze_flows(flows, scope_labels, "in", group_keys, me_role_key,
                                  exclude_ports, min_connections, max_port)
        if direction in ("out", "both"):
            flows = client.traffic_query(scope_q, [[]], start, end, max_results=max_results,
                                         query_name="illumio-rf outbound")
            if len(flows) >= max_results:
                pb.notes.append("Outbound traffic hit the limit of {} flows.".format(max_results))
            an_out = analyze_flows(flows, scope_labels, "out", group_keys, me_role_key,
                                   exclude_ports, min_connections, max_port)
    elif intra_mode == "observed":
        raise PCEError("intra_mode=observed needs the traffic search")

    # 1. inside the app
    intra_svcs = [pb.all_services()] if intra_mode == "all" else \
        (_svc_list(an_in["intra"]) if an_in else [])
    if intra_svcs:
        intra_ev = {}
        if an_in:
            kept = an_in["intra"]
            intra_ev = {"services": _svc_evidence(kept),
                        "policy_decisions": dict(an_in["intra_decisions"]),
                        "decisions_by_service": _dec_by_svc({k: v for k, v in an_in["intra_svc_dec"].items()
                                                             if k[0] in kept})}
            if intra_mode == "all":
                # All Services inside the app is the plan, not a sign of a port scan
                intra_ev["no_scan_check"] = True
        pb.add(main, "intra", "allow", "intra_scope",
               {"description": "[illumio-rf] ringfence intra-scope",
                "providers": [{"actors": "ams"}], "consumers": [{"actors": "ams"}],
                "ingress_services": intra_svcs, "unscoped_consumers": False},
               intra_ev)

    def merged(analysis):
        """Merge groups with the same peer and the same role on our side."""
        out = {}
        for g in analysis["groups"].values():
            k = (tuple(lb["href"] for lb in g["labels"]), (g["me_role"] or {}).get("href"))
            m = out.setdefault(k, {"labels": g["labels"], "me_role": g["me_role"],
                                   "services": defaultdict(int), "decisions": defaultdict(int),
                                   "svc_dec": defaultdict(int)})
            for s, v in g["services"].items():
                m["services"][s] += v
            for d, v in g["decisions"].items():
                m["decisions"][d] += v
            for d, v in g.get("svc_dec", {}).items():
                m["svc_dec"][d] += v
        return sorted(out.values(), key=lambda g: ([lb["value"] for lb in g["labels"]],
                                                   (g["me_role"] or {}).get("value", "")))

    # 2a. inbound: target app rule set
    def no_app(lbs):
        return not any(lb["key"] == app_key for lb in lbs)

    def no_env(lbs):
        # with --env, a peer without an env label would be allowed in every environment of its app
        return bool(env) and not any(lb["key"] == env_key for lb in lbs)

    def no_loc(lbs):
        # with --loc, a peer without a loc label would be allowed in every location
        return bool(loc) and not any(lb["key"] == loc_key for lb in lbs)

    def no_role(lbs):
        # with --role, a peer without a role label would be allowed with every role of its app
        return bool(use_role) and not any(lb["key"] == role_key for lb in lbs)

    review = []
    few = [0]  # services left out by --min-connections after the analysis

    def to_review(direction, peer, services, hint, ips=None, kind="workload", fqdn=None):
        kept = {k: v for k, v in services.items() if v >= min_connections}
        few[0] += len(services) - len(kept)
        services = kept
        if services:
            item = {"direction": direction, "kind": kind, "peer": peer, "services": _svc_evidence(services),
                    "connections": sum(services.values()), "hint": hint}
            if fqdn:
                item["fqdn"] = fqdn
            if ips:
                item["peer_ips"] = sorted(ips)
            review.append(item)
    side = {"inbound": "source", "outbound": "destination"}
    hint_noapp = ("The {} has no " + app_key + " label, so a rule would allow every workload with the same "
                  "labels, across apps. Add the " + app_key + " label, then run the plan command again.")
    hint_noenv = ("The {} has no " + env_key + " label, so a rule would allow its app in every environment. "
                  "Add the " + env_key + " label, then run the plan command again.")
    hint_noloc = ("The {} has no " + loc_key + " label, so a rule would allow it in every location. "
                  "Add the " + loc_key + " label, then run the plan command again.")
    hint_nolabel = "The {} workload has no labels. Label it, then run the plan command again."
    hint_noipl = "The {} is not in any IP list. Add it to an IP list, then run the plan command again."

    if an_in and allow_from_traffic:
        for g in merged(an_in):
            if no_app(g["labels"]):
                to_review("inbound", _labels_desc(g["labels"]), g["services"], hint_noapp.format(side["inbound"]))
                continue
            if no_env(g["labels"]):
                to_review("inbound", _labels_desc(g["labels"]), g["services"], hint_noenv.format(side["inbound"]))
                continue
            if no_loc(g["labels"]):
                to_review("inbound", _labels_desc(g["labels"]), g["services"], hint_noloc.format(side["inbound"]))
                continue
            pb.add(main, "in", "allow", "inbound",
                   {"description": "[illumio-rf] inbound from " + _labels_desc(g["labels"]),
                    "providers": pb.role_actor(g["me_role"]),
                    "consumers": [_lbl_actor(lb) for lb in g["labels"]],
                    "ingress_services": _svc_list(g["services"]),
                    "unscoped_consumers": True},
                   {"services": _svc_evidence(g["services"]),
                    "policy_decisions": dict(g["decisions"]),
                    "decisions_by_service": _dec_by_svc(g["svc_dec"]),
                    "no_role_label": no_role(g["labels"])})

    # 2b. outbound: destination app rule set
    manual = []
    if an_out and allow_from_traffic:
        for g in merged(an_out):
            app_env, peer_role = pb.split_app_env_role(g["labels"])
            if no_app(g["labels"]):
                to_review("outbound", _labels_desc(g["labels"]), g["services"],
                          hint_noapp.format(side["outbound"]))
                continue
            if no_env(g["labels"]):
                to_review("outbound", _labels_desc(g["labels"]), g["services"],
                          hint_noenv.format(side["outbound"]))
                continue
            if no_loc(g["labels"]):
                to_review("outbound", _labels_desc(g["labels"]), g["services"],
                          hint_noloc.format(side["outbound"]))
                continue
            try:
                key = pb.app_ruleset(app_env)
            except PolicyConflict as e:
                pb.notes.append("Left out the outbound rules to {}. {} Add them by hand."
                                .format(_labels_desc(g["labels"]), e))
                continue
            consumers = [_lbl_actor(lb) for lb in scope_lbs]
            if use_role and g["me_role"]:
                consumers.append(_lbl_actor(g["me_role"]))
            pb.add(key, "out", "allow", "outbound",
                   {"description": "[illumio-rf] outbound from " + _labels_desc(scope_lbs),
                    "providers": pb.peer_actors(g["labels"]),
                    "consumers": consumers,
                    "ingress_services": _svc_list(g["services"]),
                    "unscoped_consumers": True},
                   {"services": _svc_evidence(g["services"]),
                    "policy_decisions": dict(g["decisions"]),
                    "decisions_by_service": _dec_by_svc(g["svc_dec"]),
                    "no_role_label": no_role(g["labels"])})

    # 2c. IP addresses in an IP list become rules. Unlabeled workloads and IP addresses in no IP list
    #     are listed for review and get no rule.
    if allow_from_traffic and (an_in or an_out):
        matcher = IPListMatcher(client.ip_lists())

        def iplist_groups(analysis, direction):
            out, unknown = {}, {}
            for p in analysis["peer_ips"]:
                il = matcher.match(p["ip"])
                if not il:
                    # one entry per destination: its FQDN if the PCE knows one, else its IP address
                    u = unknown.setdefault(p.get("fqdn") or p["ip"], {"ips": set(), "fqdn": p.get("fqdn"),
                                                                       "services": defaultdict(int)})
                    u["ips"].add(p["ip"])
                    for sv, v in p["services"].items():
                        u["services"][sv] += v
                    continue
                # keep scan-like IPs out of the rule for the other IPs in the same IP list
                scan = bool(scan_threshold) and len(p["services"]) >= scan_threshold
                k = (il["href"], (p["me_role"] or {}).get("href"), p["ip"] if scan else None)
                g = out.setdefault(k, {"ip_list": {"href": il["href"], "name": il.get("name")},
                                       "me_role": p["me_role"], "ips": [], "scan_ports": 0,
                                       "has_fqdns": bool(il.get("fqdns")),
                                       "services": defaultdict(int), "decisions": defaultdict(int),
                                       "svc_dec": defaultdict(int)})
                g["ips"].append(p["ip"])
                g["scan_ports"] = max(g["scan_ports"], len(p["services"]))
                for sv, v in p["services"].items():
                    g["services"][sv] += v
                for d, v in p["decisions"].items():
                    g["decisions"][d] += v
                for d, v in p.get("svc_dec", {}).items():
                    g["svc_dec"][d] += v
            hint = hint_noipl.format(side[direction])
            for name, u in sorted(unknown.items(), key=lambda kv: (-sum(kv[1]["services"].values()), kv[0])):
                by_name = matcher.fqdn_match(u["fqdn"])
                h = hint if not by_name else (
                    "The FQDN is in the IP list {}, but the tool finds IP lists only by IP address. Add a rule "
                    "with that IP list by hand if the traffic is needed.".format(", ".join(by_name)))
                to_review(direction, name, u["services"], h, u["ips"], kind="ip", fqdn=u["fqdn"])
            return sorted(out.values(), key=lambda g: (g["ip_list"]["name"] or "",
                                                       (g["me_role"] or {}).get("value", "")))

        def evid(services, extra, decisions=None, svc_dec=None):
            kept = {k: v for k, v in services.items() if v >= min_connections}
            few[0] += len(services) - len(kept)
            services = kept
            ev = dict({"services": _svc_evidence(services)}, **extra)
            if decisions:
                ev["policy_decisions"] = dict(decisions)
            if svc_dec:
                ev["decisions_by_service"] = _dec_by_svc(svc_dec)
            return services, ev

        fqdn_lists = set()

        def ipl_extra(g):
            if g["has_fqdns"]:
                fqdn_lists.add(g["ip_list"]["name"] or g["ip_list"]["href"])
            return {"peer_ips": sorted(g["ips"]), "scan_ports": g["scan_ports"]}

        for way, an in (("inbound", an_in), ("outbound", an_out)):
            for p in sorted((an or {}).get("peer_workloads") or [], key=lambda p: p["workload"]["name"] or ""):
                to_review(way, "workload " + (p["workload"]["name"] or ""), p["services"],
                          hint_nolabel.format(side[way]))
        if an_in:
            for g in iplist_groups(an_in, "inbound"):
                svcs, ev = evid(g["services"], ipl_extra(g), g["decisions"], g["svc_dec"])
                if svcs:
                    pb.add(main, "in", "allow", "inbound_iplist",
                           {"description": "[illumio-rf] inbound from IP list " + (g["ip_list"]["name"] or ""),
                            "providers": pb.role_actor(g["me_role"]),
                            "consumers": [{"ip_list": dict(g["ip_list"])}],
                            "ingress_services": _svc_list(svcs), "unscoped_consumers": True}, ev)
        if an_out:
            for g in iplist_groups(an_out, "outbound"):
                svcs, ev = evid(g["services"], ipl_extra(g), g["decisions"], g["svc_dec"])
                if svcs:
                    pb.add(main, "out", "allow", "outbound_iplist",
                           {"description": "[illumio-rf] outbound to IP list " + (g["ip_list"]["name"] or ""),
                            "providers": [{"ip_list": dict(g["ip_list"])}],
                            "consumers": pb.role_actor(g["me_role"]),
                            "ingress_services": _svc_list(svcs), "unscoped_consumers": False}, ev)
        if fqdn_lists:
            pb.notes.append("The IP lists {} also hold FQDNs, so their rules allow those names too. Check that "
                            "this is intended.".format(", ".join(sorted(fqdn_lists))))
    if review:
        pb.notes.append("No rules were made for {} peers, which are listed under 'Needs review'. Label them "
                        "or add them to IP lists, then run the plan command again.".format(len(review)))

    blocked = [r for r in pb.rules if (r.get("evidence") or {}).get("was_blocked")]
    if blocked:
        pb.notes.append("{} rules marked [check: was blocked] include traffic that the PCE blocked. Adding "
                        "them to the draft opens that traffic. Keep them only if the traffic is needed.".format(len(blocked)))
    dyn = [r for r in pb.rules if (r.get("evidence") or {}).get("dynamic_ports")]
    if dyn:
        pb.notes.append("{} rules marked [check: ports {}+] use dynamic ports. These are often replies or "
                        "traffic recorded in the wrong direction. Check them before you run the apply command, and remove "
                        "them from the plan JSON if they are not needed.".format(len(dyn), DYNAMIC_PORT_MIN))
    scans = [r for r in pb.rules if (r.get("evidence") or {}).get("scan_suspect")]
    if scans:
        pb.notes.append("{1} peers used {0} or more ports and may be port scans. Their rules are "
                        "disabled. Check them on the PCE before enabling them."
                        .format(scan_threshold, len(scans)))
    norole = [r for r in pb.rules if (r.get("evidence") or {}).get("no_role_label")]
    if norole:
        pb.notes.append("{} rules marked [check: no role label] are for peers without a role label, so they "
                        "allow every role of the peer's app. Add the role label and plan again if that is "
                        "too wide.".format(len(norole)))
    sk = defaultdict(int)
    for a in (an_in, an_out):
        for k, v in ((a or {}).get("skipped") or {}).items():
            sk[k] += v
    if sk["excluded"]:
        pb.notes.append("Left out {} flows on the ports given with --exclude-port.".format(sk["excluded"]))
    if sk["few"] or few[0]:
        pb.notes.append("Left out {} services with fewer than {} connections, because of --min-connections. "
                        "They are not under 'Needs review' either.".format(sk["few"] + few[0], min_connections))
    if sk["no_port"]:
        pb.notes.append("Skipped {} TCP or UDP flows without a port. A rule for them would allow every port."
                        .format(sk["no_port"]))
    if sk["not_scope"] or sk["no_proto"]:
        pb.notes.append("Skipped {} flows whose workload on the target app's side is not in the scope, such as "
                        "traffic to a virtual service, or that have no protocol.".format(sk["not_scope"] + sk["no_proto"]))
    zero = sum(1 for a in (an_in, an_out) for k in ((a or {}).get("high_ports") or {}) if k[0] == 0)
    if zero:
        pb.notes.append("Skipped {} services on port 0, which usually come from IP fragments.".format(zero))
    hp = sum(1 for a in (an_in, an_out) for k in ((a or {}).get("high_ports") or {}) if k[0] != 0)
    if hp:
        pb.notes.append("Skipped {1} services on ports above {0}, which are usually replies or ephemeral "
                        "ports. Raise --max-port or add them to the plan JSON if needed.".format(max_port, hp))
    pb.finish(main)
    if any(r["ruleset"] != main for r in pb.rules):
        pb.notes.append("Outbound rules go into the destination apps' policies, so other apps' policies change too.")
    if direction == "in":
        pb.notes.append("This plan has no rules for traffic the target app sends. Full Enforcement also blocks "
                        "it, so before you switch, plan again with --outbound observed.")
    if use_traffic:
        pb.notes.append("The plan covers only traffic seen in the last {} days. Traffic that runs less often, "
                        "such as quarterly or year-end work or DR failover, is not in it. Add rules for "
                        "it before Full Enforcement, or plan again with a longer --days.".format(days))
    pb.notes.append("Next: run the apply command, check with the verify command, review in Draft View and provision, "
                    "then move the workloads to Full Enforcement.")

    if not allow_from_traffic:
        if an_in:
            manual = _manual_items(an_in, "inbound") + manual
        if an_out:
            manual += _manual_items(an_out, "outbound")
    manual = review + manual

    return {
        "tool": "illumio-rf", "tool_version": __version__, "kind": "ringfence",
        "generated_at": _now_iso(), "pce": pce_url, "org_id": client.org_id,
        "scope": [{"key": lb["key"], "value": lb["value"], "href": lb["href"]} for lb in scope_lbs],
        "workload_count": len(wls),
        "traffic_days": days if use_traffic else None,
        "direction": direction,
        "main_ruleset": main,
        "rulesets": pb.rulesets,
        "rules": pb.rules,
        "manual_review": manual,
        "notes": pb.notes,
    }


# ----------------------------------------------------------- verify
ENFORCEMENT_NAMES = {"idle": "Idle", "visibility_only": "Visibility", "selective": "Selective",
                     "full": "Full"}


def _is_managed(w):
    if "managed" in w:
        return bool(w["managed"])
    return bool(w.get("ven") or (w.get("agent") or {}).get("href"))


def verify(client, app, env=None, days=35, app_key="app", env_key="env",
           max_results=100000, update_rules=False, loc=None, loc_key="loc"):
    """Collect what is needed to decide on Full Enforcement. Only reads from the PCE.

    - the enforcement mode of each workload in the scope
    - traffic to and from the app that the draft policy does not allow
    """
    scope_lbs = resolve_scope_labels(client, app, env, loc, app_key, env_key, loc_key)
    wls = client.workloads([lb["href"] for lb in scope_lbs])
    wl_rows = [{"hostname": w.get("hostname") or w.get("name"),
                "enforcement": (ENFORCEMENT_NAMES.get(w.get("enforcement_mode"),
                                                      w.get("enforcement_mode") or "-")
                                if _is_managed(w) else "-"),
                "managed": _is_managed(w),
                "labels": _labels_desc(list(wl_labels(w).values()))} for w in wls]
    scope_q = [[{"label": {"href": lb["href"]}} for lb in scope_lbs]]
    start, end = _days_ago_iso(days), _now_iso()
    flows = []
    notes = []
    truncated = False
    for name, src, dst in (("in", [[]], scope_q), ("out", scope_q, [[]])):
        got = client.traffic_query(src, dst, start, end, max_results=max_results,
                                   query_name="illumio-rf verify " + name,
                                   update_rules=update_rules)
        if len(got) >= max_results:
            truncated = True
            notes.append("{} traffic hit the limit of {} flows, so some traffic was not checked. "
                         "Raise --max-results up to 200000 or shorten --days."
                         .format("Inbound" if name == "in" else "Outbound", max_results))
        for f in got:
            f["_dir"] = name
            flows.append(f)
    seen = set()
    have_draft = False
    undecided = 0
    blocked = defaultdict(int)
    for f in flows:
        # traffic inside the app shows up in both directions. Everything that tells two flows apart is
        # in the key, the decision too, so a blocked flow is never dropped as a copy of an allowed one.
        key = json.dumps([(f.get("src") or {}).get("ip"), (f.get("dst") or {}).get("ip"),
                          f.get("service"), f.get("icmp_type"), f.get("icmp_code"), f.get("timestamp_range"),
                          f.get("draft_policy_decision")], sort_keys=True)
        if key in seen:
            continue
        seen.add(key)
        d = f.get("draft_policy_decision")
        if d is None:
            undecided += 1
            continue
        have_draft = True
        if not str(d).startswith("allowed"):
            s, t = f.get("src") or {}, f.get("dst") or {}
            sw, tw = s.get("workload") or {}, t.get("workload") or {}
            k = (s.get("ip") if not sw else (sw.get("hostname") or sw.get("name") or sw.get("href")),
                 t.get("ip") if not tw else (tw.get("hostname") or tw.get("name") or tw.get("href")),
                 svc_str(f["service"]) if (f.get("service") or {}).get("proto") is not None else "?",
                 d)
            blocked[k] += int(f.get("num_connections") or 1)
    if not have_draft:
        notes.append("The PCE returned no draft policy decisions. Check the traffic in Draft View.")
    elif undecided:
        notes.append("The PCE returned no draft policy decision for {} flows, so they were not checked. "
                     "Run the verify command again later, or check them in Draft View.".format(undecided))
    not_full = [w for w in wl_rows if w["managed"] and w["enforcement"] != "Full"]
    if wl_rows and not any(w["managed"] for w in wl_rows):
        notes.append("Every workload in the scope is unmanaged, so none can move to Full Enforcement.")
    return {
        "scope": [{"key": lb["key"], "value": lb["value"]} for lb in scope_lbs],
        "workloads": wl_rows,
        "not_full_count": len(not_full),
        "draft_available": have_draft,
        # True only if every flow got a draft decision and no query hit its limit
        "complete": have_draft and not undecided and not truncated,
        "undecided_count": undecided,
        "truncated": truncated,
        "would_block": [{"src": k[0], "dst": k[1], "service": k[2], "draft_decision": k[3],
                         "connections": v} for k, v in sorted(blocked.items(), key=lambda kv: -kv[1])],
        "flow_count": len(seen),
        "notes": notes,
    }


# ----------------------------------------------------------- apply
def _planned_scope(rs_plan):
    return [a["label"]["href"] for a in (rs_plan.get("scopes") or [[]])[0] if "label" in a]


def _check_existing_ruleset(client, rs_plan):
    """The policy as it is now, or None if it does not exist yet. Nothing is written.

    Raises PCEError if the policy now has another scope than the plan, because the plan's rules
    would then apply to workloads nobody reviewed them for.
    """
    href = rs_plan.get("existing_href")
    if href:
        rs = client.get(href)
        if _pending_delete(rs):
            raise PCEError("The policy '{}' is deleted in the draft. Revert the deletion in Draft View, then make "
                           "the plan again.".format(rs_plan["name"]))
        if rs.get("name") != rs_plan["name"]:
            raise PCEError("The policy {} is now named '{}', not '{}'. Make the plan again."
                           .format(href, rs.get("name"), rs_plan["name"]))
        if not _scope_matches(rs, _planned_scope(rs_plan)):
            raise PCEError("The scope of the policy '{}' changed after the plan was made. It is now {}. "
                           "Make the plan again.".format(rs_plan["name"], _scope_text(rs, client)))
        return rs
    rs = _find_ruleset(client, rs_plan["name"])
    if rs and _pending_delete(rs):
        raise PCEError("The policy '{}' is deleted in the draft. Revert the deletion in Draft View, then make "
                       "the plan again.".format(rs_plan["name"]))
    if rs and not _scope_matches(rs, _planned_scope(rs_plan)):
        raise PCEError("The policy '{}' was created after the plan was made, and its scope is {}. "
                       "Make the plan again.".format(rs_plan["name"], _scope_text(rs, client)))
    return rs


def _create_ruleset(client, rs_plan, log):
    created = client.post(client.org_path + "/sec_policy/draft/rule_sets", {
        "name": rs_plan["name"], "description": rs_plan.get("description", ""),
        "scopes": rs_plan["scopes"], "enabled": True})
    if not isinstance(created, dict) or not isinstance(created.get("href"), str):
        raise PCEError("The PCE did not return the new policy")
    return created["href"]


def _check_plan_rules(plan, rulesets):
    """Check every rule before anything is written, so a broken plan stops with nothing added."""
    rules = plan.get("rules")
    if not isinstance(rules, list):
        raise PCEError("The plan has no list of rules")
    ids = set()
    for n, r in enumerate(rules, start=1):
        where = "Rule {}".format(r.get("id", "#{}".format(n)) if isinstance(r, dict) else "#{}".format(n))
        if not isinstance(r, dict) or not isinstance(r.get("body"), dict):
            raise PCEError(where + " has no body")
        if r.get("id") in ids:
            raise PCEError(where + " appears twice")
        ids.add(r.get("id"))
        if r.get("type", "allow") != "allow":
            raise PCEError("{} has type {}. Only allow rules can be added".format(where, r.get("type")))
        if r.get("ruleset", "main") not in rulesets:
            raise PCEError("{} refers to policy '{}', which is not in the plan".format(where, r.get("ruleset")))
        b = r["body"]
        for side in ("providers", "consumers"):
            acts = b.get(side)
            if not isinstance(acts, list) or not acts:
                raise PCEError("{} has no {}".format(where, side))
            for a in acts:
                if not isinstance(a, dict) or not (
                        a.get("actors") == "ams"
                        or any(isinstance(a.get(k), dict) and isinstance(a[k].get("href"), str)
                               for k in ("label", "ip_list", "workload", "label_group"))):
                    raise PCEError("{} has an entry in {} that the tool does not understand: {}"
                                   .format(where, side, json.dumps(a)[:100]))
        for k in UNSUPPORTED_SETTINGS:
            if k in b and b[k] is not False:
                raise PCEError("{} has {}: {}. The tool adds rules only without {}, so nothing was added. Remove "
                               "it from the plan, or add the rule in the PCE console".format(
                                   where, k, json.dumps(b[k]), ", ".join(UNSUPPORTED_SETTINGS)))
        for k in ("enabled", "unscoped_consumers"):
            if k in b and not isinstance(b[k], bool):
                raise PCEError("{} has {}: {}, which must be true or false".format(where, k, json.dumps(b[k])))
        if "description" in b and not isinstance(b["description"], str):
            raise PCEError(where + " has a description that is not text")
        if "resolve_labels_as" in b:
            rla = b["resolve_labels_as"]
            if not isinstance(rla, dict) or set(rla) - {"providers", "consumers"} or not all(
                    isinstance(rla.get(side), list) and rla[side]
                    and all(x in ("workloads", "virtual_services") for x in rla[side])
                    for side in ("providers", "consumers")):
                raise PCEError("{} has a resolve_labels_as the tool does not understand: {}"
                               .format(where, json.dumps(rla)[:100]))
        svcs = b.get("ingress_services")
        if not isinstance(svcs, list) or not svcs:
            raise PCEError(where + " has no services")
        for x in svcs:
            if not isinstance(x, dict) or not (isinstance(x.get("href"), str) or isinstance(x.get("proto"), int)):
                raise PCEError("{} has a service the tool does not understand: {}".format(where, json.dumps(x)[:100]))
    for key, rsp in rulesets.items():
        if not isinstance(rsp, dict) or not isinstance(rsp.get("name"), str) or not rsp.get("scopes"):
            raise PCEError("The policy '{}' in the plan has no name or scope".format(key))


_MARK = re.compile(r"^((?:\[(?:check|disabled)[^\]]*\] )*)")


def apply_summary(rule):
    """What the apply command shows for a rule: made again from the body it writes.

    The plan JSON can be edited by hand, so the summary saved in it may no longer match the body.
    Only the [check: ...] and [disabled: ...] marks are taken from the saved summary.
    """
    body = rule.get("body") or {}
    marks = _MARK.match(rule.get("summary") or "").group(1)
    if body.get("enabled") is False and "[disabled" not in marks:
        marks += "[disabled] "
    if body.get("enabled") is not False:
        marks = re.sub(r"\[disabled[^\]]*\] ", "", marks)
    return marks + rule_summary(body, rule.get("type", "allow"))


def check_plan(plan):
    """Check the plan file before anything is shown or written. Returns its policies."""
    if not isinstance(plan, dict):
        raise PCEError("The file is not a plan")
    rulesets = plan.get("rulesets") or {"main": plan.get("ruleset")}  # plans from v0.2 and earlier
    _check_plan_rules(plan, rulesets)
    _prepare_rules(plan)
    return rulesets


def _prepare_rules(plan):
    """The request body and the duplicate key of every rule, made before anything is written."""
    out = []
    for r in plan["rules"]:
        try:
            rule_type = r.get("type", "allow")
            out.append((r, to_api_body(r["body"], "legacy", rule_type), _canon_rule(r["body"], rule_type)))
        except Exception as e:  # noqa: BLE001  a rule that cannot be turned into a request stops apply
            raise PCEError("Rule {} cannot be turned into a request for the PCE: {}: {}"
                           .format(r.get("id"), type(e).__name__, e))
    return out


class ApplyStopped(PCEError):
    """apply stopped partway. partial holds what was added before the stop."""

    def __init__(self, message, partial):
        super().__init__(message)
        self.partial = partial


def apply_plan(client, plan, log=print):
    """Add the plan to the draft policy."""
    if int(plan.get("org_id", client.org_id)) != client.org_id:
        raise PCEError("The plan is for org {} but you are connected to org {}"
                       .format(plan.get("org_id"), client.org_id))
    rulesets = check_plan(plan)
    prepared = _prepare_rules(plan)

    if detect_rule_schema(client) == "new":
        raise PCEError("Existing rules use sources and destinations instead of consumers and providers. "
                       "This PCE uses a rule format the tool does not support yet. Nothing was added.")
    # check every policy the rules go into before the first write
    hrefs, have = {}, {}
    for rs_key in dict.fromkeys(r.get("ruleset", "main") for r in plan["rules"]):
        rs = _check_existing_ruleset(client, rulesets[rs_key])
        if rs:
            hrefs[rs_key] = rs["href"]
            have[rs_key] = {_canon_rule(x, t): x.get("href") for x, t in _existing_rules(client, rs, [])}

    results = []
    skipped = 0
    r, posting = None, None
    try:
        for r, body, canon in prepared:
            rs_key = r.get("ruleset", "main")
            if rs_key not in hrefs:
                posting = "policy"
                hrefs[rs_key] = _create_ruleset(client, rulesets[rs_key], log)
                posting = None
                have[rs_key] = {}
                log("Created draft policy {}: {}".format(rulesets[rs_key]["name"], hrefs[rs_key]))
            rule_type = r.get("type", "allow")
            if canon in have[rs_key]:
                skipped += 1
                results.append({"id": r["id"], "ruleset": rs_key, "ruleset_href": hrefs[rs_key],
                                "type": rule_type, "href": have[rs_key][canon], "status": "already in the draft"})
                log("  skipped {} [{}]: already in the draft".format(r["id"], rulesets[rs_key]["name"]))
                continue
            posting = "rule"
            created = client.post(hrefs[rs_key] + "/sec_rules", body)
            if not isinstance(created, dict) or not isinstance(created.get("href"), str):
                raise PCEError("The PCE did not return the new rule")
            posting = None
            # record the rule before anything else, such as printing, can fail
            have[rs_key][canon] = created["href"]
            results.append({"id": r["id"], "ruleset": rs_key, "ruleset_href": hrefs[rs_key],
                            "type": rule_type, "href": created["href"], "status": "added"})
            log("  added {} [{}]: {}  -> {}".format(r["id"], rulesets[rs_key]["name"],
                                                      apply_summary(r), created["href"]))
    except (Exception, KeyboardInterrupt) as e:  # noqa: BLE001  any stop after a write is reported with what was added
        # 4xx and 503 mean the PCE did not carry out the request. Without an answer, or with another 5xx
        # such as a 504 from a gateway, it may have
        status = e.status if isinstance(e, PCEError) else None
        maybe = None if status and (400 <= status < 500 or status == 503) else posting
        if maybe == "rule" and r is not None:
            results.append({"id": r.get("id"), "ruleset": r.get("ruleset", "main"),
                            "ruleset_href": hrefs.get(r.get("ruleset", "main")), "type": r.get("type", "allow"),
                            "href": None, "status": "maybe added"})
        added = len([x for x in results if x["status"] == "added"])
        reason = "stopped by the user" if isinstance(e, KeyboardInterrupt) else str(e) or type(e).__name__
        raise ApplyStopped(
            "Stopped at rule {} after adding {} rules: {}\n{}"
            "Rules added so far stay in the draft. Fix the cause and run the apply command again with the same plan: "
            "rules already in the draft are skipped. To undo, revert the policies in Draft View."
            .format((r or {}).get("id"), added, reason,
                    "{} may have been added, because the PCE's answer did not arrive. Check the policy in "
                    "Draft View.\n".format("Rule {}".format(r.get("id")) if maybe == "rule" else
                                           "The policy '{}'".format(rulesets[rs_key]["name"]))
                    if maybe and r is not None else ""),
            {"rulesets": hrefs, "rules": results, "stopped_at": (r or {}).get("id"), "error": reason})
    if skipped:
        log("Skipped {} rules that are already in the draft.".format(skipped))
    if not any(x["status"] == "added" for x in results):
        log("No rules to add.")
    log("Done. The rules are in the draft policy. Review them on the PCE, then provision.")
    return {"rulesets": hrefs, "rules": results}
