"""Application ringfencing: build a plan from traffic and add it to the draft policy.

  1. build_plan()  resolves labels, reads existing rule sets and traffic, and returns a plan dict
  2. optional: a person edits the plan JSON to drop rules before applying
  3. apply_plan()  adds the plan to the draft policy
"""

import datetime as _dt
import json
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
def _now_iso():
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


DYNAMIC_PORT_MIN = 49152  # start of the dynamic and private port range


def provenance(days=None, use_traffic=True):
    """Text added to rule descriptions, e.g. illumio-rf v0.5.0 2026-12-16 / traffic 2026-11-11..2026-12-16 (35d)"""
    today = _dt.datetime.now(_dt.timezone.utc)
    s = "illumio-rf v{} {}".format(__version__, today.strftime("%Y-%m-%d"))
    if use_traffic and days:
        start = today - _dt.timedelta(days=days)
        s += " / traffic {}..{} ({}d)".format(start.strftime("%Y-%m-%d"), today.strftime("%Y-%m-%d"), days)
    return s


def _days_ago_iso(days):
    t = _dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=days)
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


def _canon_rule(body, rule_type="allow"):
    def actors(lst):
        return tuple(sorted(json.dumps(_api_actor(a), sort_keys=True) for a in lst or []))
    return (actors(body.get("consumers")), actors(body.get("providers")),
            tuple(sorted(json.dumps(_api_service(s), sort_keys=True)
                         for s in body.get("ingress_services") or [])),
            bool(body.get("unscoped_consumers")), rule_type)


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
            continue
        svc = f.get("service") or {}
        proto = svc.get("proto")
        port = svc.get("port")
        if proto is None or (port is not None and port in exclude_ports):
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
        g["services"] = {k: v for k, v in g["services"].items() if v >= min_connections}
    groups = {k: g for k, g in groups.items() if g["services"]}
    return {"intra": dict(intra), "groups": groups,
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
    """Find the narrowest IP list that contains an address.

    IP lists that cover every address, such as 'Any (0.0.0.0/0 and ::/0)', are left out:
    a rule with such a list would allow traffic from or to anywhere.
    """

    def __init__(self, ip_lists):
        import ipaddress
        self._ip = ipaddress.ip_address
        self.lists = []
        for il in ip_lists:
            inc, exc = _ip_ranges(il)
            if inc and not any(n.prefixlen == 0 for n in inc):
                self.lists.append((il, inc, exc))

    def match(self, ip):
        try:
            a = self._ip(ip)
        except ValueError:
            return None
        best, size = None, None
        for il, inc, exc in self.lists:
            if any(a.version == n.version and a in n for n in exc):
                continue
            hit = [n for n in inc if a.version == n.version and a in n]
            if not hit:
                continue
            s = min(n.num_addresses for n in hit)
            if size is None or s < size or (s == size and il.get("name", "") < best.get("name", "")):
                best, size = il, s
        return best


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


def _existing_canon(client, rs, notes):
    have = {_canon_rule(r, "allow") for r in rs.get("rules") or []}
    if "deny_rules" in rs:
        # the rule set already includes deny_rules, so no extra request is needed
        for r in rs.get("deny_rules") or []:
            have.add(_canon_rule(r, _existing_rule_type(r)))
        return have
    try:
        for r in client.deny_rules(rs["href"]):
            have.add(_canon_rule(r, _existing_rule_type(r)))
    except PCEError as e:
        notes.append("Could not read the deny rules of {}. Duplicates are checked against allow rules only: {}"
                     .format(rs.get("name"), e))
    return have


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
        if rs and not _scope_matches(rs, label_hrefs):
            raise PolicyConflict("The policy '{}' exists, but its scope is {}. The tool adds rules only to a "
                                 "policy whose only scope is exactly the planned one."
                                 .format(name, _scope_text(rs, self.client)))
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
        nports = len((evidence or {}).get("services") or {})
        scan = self.scan_threshold and nports >= self.scan_threshold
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
        nports = (evidence or {}).get("ports_before_split") or len((evidence or {}).get("services") or {})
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
        have = {}
        for k, rs in self._rs_objs.items():
            have[k] = _existing_canon(self.client, rs, self.notes) if rs else set()
        merged, seen = [], set()
        for r in self.rules:
            c = (r["ruleset"],) + _canon_rule(r["body"], r["type"])
            if c in seen:
                continue  # duplicate within the plan
            seen.add(c)
            merged.append(r)
        before = len(merged)
        self.rules = [r for r in merged
                      if _canon_rule(r["body"], r["type"]) not in have.get(r["ruleset"], set())]
        if before != len(self.rules):
            self.notes.append("Left out {} rules that already exist.".format(before - len(self.rules)))
        used = [k for k in self.rulesets if k != main_key and any(r["ruleset"] == k for r in self.rules)]
        order = {k: i for i, k in enumerate([main_key] + used)}
        self.rules.sort(key=lambda r: order.get(r["ruleset"], 99))
        for n, r in enumerate(self.rules, start=1):
            r["id"] = str(n)
        self.rulesets = {k: v for k, v in self.rulesets.items() if k == main_key or k in used}


def _manual_items(an, direction):
    side = "source" if direction == "inbound" else "destination"
    out = []
    for ip, svcs in sorted(an["unlabeled_ips"].items()):
        out.append({"direction": direction, "peer_ip": ip, "services": _svc_evidence(svcs),
                    "hint": "Unknown {}. Add it as an unmanaged workload with labels, "
                            "or create an IP list and add a rule.".format(side)})
    for host, svcs in sorted(an["unlabeled_workloads"].items()):
        out.append({"direction": direction, "peer_workload": host, "services": _svc_evidence(svcs),
                    "hint": "The {} workload has no labels. Label it, then run the plan command again.".format(side)})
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
        pb.add(main, "intra", "allow", "intra_scope",
               {"description": "[illumio-rf] ringfence intra-scope",
                "providers": [{"actors": "ams"}], "consumers": [{"actors": "ams"}],
                "ingress_services": intra_svcs, "unscoped_consumers": False},
               _svc_evidence(an_in["intra"]) if an_in else {})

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

    review = []

    def to_review(direction, peer, services, hint, ips=None, kind="workload", fqdn=None):
        services = {k: v for k, v in services.items() if v >= min_connections}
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
            pb.add(main, "in", "allow", "inbound",
                   {"description": "[illumio-rf] inbound from " + _labels_desc(g["labels"]),
                    "providers": pb.role_actor(g["me_role"]),
                    "consumers": [_lbl_actor(lb) for lb in g["labels"]],
                    "ingress_services": _svc_list(g["services"]),
                    "unscoped_consumers": True},
                   {"services": _svc_evidence(g["services"]),
                    "policy_decisions": dict(g["decisions"]),
                    "decisions_by_service": _dec_by_svc(g["svc_dec"])})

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
                    "decisions_by_service": _dec_by_svc(g["svc_dec"])})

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
                                       "me_role": p["me_role"], "ips": [],
                                       "services": defaultdict(int), "decisions": defaultdict(int),
                                       "svc_dec": defaultdict(int)})
                g["ips"].append(p["ip"])
                for sv, v in p["services"].items():
                    g["services"][sv] += v
                for d, v in p["decisions"].items():
                    g["decisions"][d] += v
                for d, v in p.get("svc_dec", {}).items():
                    g["svc_dec"][d] += v
            hint = hint_noipl.format(side[direction])
            for name, u in sorted(unknown.items(), key=lambda kv: (-sum(kv[1]["services"].values()), kv[0])):
                to_review(direction, name, u["services"], hint, u["ips"], kind="ip", fqdn=u["fqdn"])
            return sorted(out.values(), key=lambda g: (g["ip_list"]["name"] or "",
                                                       (g["me_role"] or {}).get("value", "")))

        def evid(services, extra, decisions=None, svc_dec=None):
            services = {k: v for k, v in services.items() if v >= min_connections}
            ev = dict({"services": _svc_evidence(services)}, **extra)
            if decisions:
                ev["policy_decisions"] = dict(decisions)
            if svc_dec:
                ev["decisions_by_service"] = _dec_by_svc(svc_dec)
            return services, ev

        for way, an in (("inbound", an_in), ("outbound", an_out)):
            for p in sorted((an or {}).get("peer_workloads") or [], key=lambda p: p["workload"]["name"] or ""):
                to_review(way, "workload " + (p["workload"]["name"] or ""), p["services"],
                          hint_nolabel.format(side[way]))
        if an_in:
            for g in iplist_groups(an_in, "inbound"):
                svcs, ev = evid(g["services"], {"peer_ips": sorted(g["ips"])}, g["decisions"], g["svc_dec"])
                if svcs:
                    pb.add(main, "in", "allow", "inbound_iplist",
                           {"description": "[illumio-rf] inbound from IP list " + (g["ip_list"]["name"] or ""),
                            "providers": pb.role_actor(g["me_role"]),
                            "consumers": [{"ip_list": dict(g["ip_list"])}],
                            "ingress_services": _svc_list(svcs), "unscoped_consumers": True}, ev)
        if an_out:
            for g in iplist_groups(an_out, "outbound"):
                svcs, ev = evid(g["services"], {"peer_ips": sorted(g["ips"])}, g["decisions"], g["svc_dec"])
                if svcs:
                    pb.add(main, "out", "allow", "outbound_iplist",
                           {"description": "[illumio-rf] outbound to IP list " + (g["ip_list"]["name"] or ""),
                            "providers": [{"ip_list": dict(g["ip_list"])}],
                            "consumers": pb.role_actor(g["me_role"]),
                            "ingress_services": _svc_list(svcs), "unscoped_consumers": False}, ev)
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
                        "such as monthly batch jobs, year-end work or DR failover, is not in it. Add rules for "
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
    for name, src, dst in (("in", [[]], scope_q), ("out", scope_q, [[]])):
        got = client.traffic_query(src, dst, start, end, max_results=max_results,
                                   query_name="illumio-rf verify " + name,
                                   update_rules=update_rules)
        if len(got) >= max_results:
            notes.append("{} traffic hit the limit of {} flows, so some traffic was not checked. "
                         "Raise --max-results up to 200000 or shorten --days."
                         .format("Inbound" if name == "in" else "Outbound", max_results))
        for f in got:
            f["_dir"] = name
            flows.append(f)
    seen = set()
    have_draft = False
    blocked = defaultdict(int)
    for f in flows:
        key = json.dumps([f.get("src", {}).get("ip"), f.get("dst", {}).get("ip"),
                          f.get("service"), f.get("timestamp_range")], sort_keys=True)
        if key in seen:  # traffic inside the app shows up in both directions
            continue
        seen.add(key)
        d = f.get("draft_policy_decision")
        if d is None:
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
    not_full = [w for w in wl_rows if w["managed"] and w["enforcement"] != "Full"]
    if wl_rows and not any(w["managed"] for w in wl_rows):
        notes.append("Every workload in the scope is unmanaged, so none can move to Full Enforcement.")
    return {
        "scope": [{"key": lb["key"], "value": lb["value"]} for lb in scope_lbs],
        "workloads": wl_rows,
        "not_full_count": len(not_full),
        "draft_available": have_draft,
        "would_block": [{"src": k[0], "dst": k[1], "service": k[2], "draft_decision": k[3],
                         "connections": v} for k, v in sorted(blocked.items(), key=lambda kv: -kv[1])],
        "flow_count": len(seen),
        "notes": notes,
    }


# ----------------------------------------------------------- apply
def _ensure_ruleset(client, rs_plan, log):
    rs_href = rs_plan.get("existing_href")
    if rs_href:
        return rs_href
    rs = _find_ruleset(client, rs_plan["name"])
    if rs:
        want = [a["label"]["href"] for a in (rs_plan.get("scopes") or [[]])[0] if "label" in a]
        if not _scope_matches(rs, want):
            raise PCEError("The policy '{}' was created after the plan was made, and its scope is {}. "
                           "Make the plan again.".format(rs_plan["name"], _scope_text(rs, client)))
        log("Using the existing draft policy: " + rs["href"])
        return rs["href"]
    created = client.post(client.org_path + "/sec_policy/draft/rule_sets", {
        "name": rs_plan["name"], "description": rs_plan.get("description", ""),
        "scopes": rs_plan["scopes"], "enabled": True})
    log("Created draft policy {}: {}".format(rs_plan["name"], created["href"]))
    return created["href"]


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
    rulesets = plan.get("rulesets") or {"main": plan["ruleset"]}  # plans from v0.2 and earlier
    for r in plan.get("rules", []):
        if r.get("type", "allow") != "allow":
            raise PCEError("Rule {} has type {}. Only allow rules can be added".format(r.get("id"), r.get("type")))
        if r.get("ruleset", "main") not in rulesets:
            raise PCEError("Rule {} refers to policy '{}', which is not in the plan"
                           .format(r.get("id"), r.get("ruleset")))

    if detect_rule_schema(client) == "new":
        raise PCEError("Existing rules use sources and destinations instead of consumers and providers. "
                       "This PCE uses a rule format the tool does not support yet. Nothing was added.")
    schema = "legacy"

    hrefs = {}
    have = {}
    results = []
    skipped = 0
    for r in plan.get("rules", []):
        rs_key = r.get("ruleset", "main")
        try:
            if rs_key not in hrefs:
                hrefs[rs_key] = _ensure_ruleset(client, rulesets[rs_key], log)
                have[rs_key] = _existing_canon(client, client.get(hrefs[rs_key]), [])
            rule_type = r.get("type", "allow")
            canon = _canon_rule(r["body"], rule_type)
            if canon in have[rs_key]:
                log("  skipped {} [{}]: already in the draft".format(r["id"], rulesets[rs_key]["name"]))
                skipped += 1
                continue
            body = to_api_body(r["body"], schema, rule_type)
            created = client.post(hrefs[rs_key] + "/sec_rules", body)
        except (PCEError, OSError) as e:
            raise ApplyStopped(
                "Stopped at rule {} after adding {} rules: {}\n"
                "Rules added so far stay in the draft. Fix the cause and run the apply command again with the same plan: "
                "rules already in the draft are skipped. To undo, revert the policies in Draft View."
                .format(r.get("id"), len(results), e),
                {"rulesets": hrefs, "rules": results, "stopped_at": r.get("id"), "error": str(e)})
        have[rs_key].add(canon)
        log("  added {} [{}]: {}  -> {}".format(r["id"], rulesets[rs_key]["name"],
                                                  r.get("summary", ""), created.get("href")))
        results.append({"id": r["id"], "ruleset": rs_key, "ruleset_href": hrefs[rs_key],
                        "type": rule_type, "href": created.get("href")})
    if skipped:
        log("Skipped {} rules that are already in the draft.".format(skipped))
    if not results:
        log("No rules to add.")
    log("Done. The rules are in the draft policy. Review them on the PCE, then provision.")
    return {"rulesets": hrefs, "rules": results}
