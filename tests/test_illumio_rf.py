"""Unit tests against a fake PCE. Run: python -m unittest discover -s tests"""

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from illumio_rf import ringfence as rf  # noqa: E402
from illumio_rf.client import PCEClient, WriteBlockedError, check_write_allowed  # noqa: E402

L = {
    "app_crm": {"href": "/orgs/1/labels/1", "key": "app", "value": "CRM"},
    "env_prod": {"href": "/orgs/1/labels/2", "key": "env", "value": "Prod"},
    "app_web": {"href": "/orgs/1/labels/3", "key": "app", "value": "Web"},
    "env_dev": {"href": "/orgs/1/labels/4", "key": "env", "value": "Dev"},
    "app_crm2": {"href": "/orgs/1/labels/5", "key": "app", "value": "CRM2"},
    "role_db": {"href": "/orgs/1/labels/6", "key": "role", "value": "DB"},
    "role_ap": {"href": "/orgs/1/labels/7", "key": "role", "value": "AP"},
    "role_web": {"href": "/orgs/1/labels/8", "key": "role", "value": "Web"},
    "loc_tokyo": {"href": "/orgs/1/labels/9", "key": "loc", "value": "Tokyo"},
    "loc_osaka": {"href": "/orgs/1/labels/10", "key": "loc", "value": "Osaka"},
}
H = {k: v["href"] for k, v in L.items()}


def wl(host, *labels, mode="selective", managed=True, hostname=True):
    """A workload in the shape the PCE uses in /workloads and in traffic flows."""
    w = {"href": "/orgs/1/workloads/" + host, "name": host, "hostname": host if hostname else None,
         "enforcement_mode": mode if managed else "idle", "managed": managed, "endpoint": False,
         "os_type": "linux", "labels": [L[x] for x in labels]}
    if managed:
        w["ven"] = {"href": "/orgs/1/vens/" + host}
    return w


CRM1 = wl("crm-db01", "app_crm", "env_prod", "role_db", mode="full")
CRM2 = wl("crm-ap01", "app_crm", "env_prod", "role_ap")
WEB = wl("web01", "app_web", "env_prod", "role_web")
CRM_DEV = wl("crm-dev01", "app_crm", "env_dev")
NOLABEL = wl("legacy01")
IPS = {"crm-db01": "10.0.0.1", "crm-ap01": "10.0.0.2", "web01": "10.0.1.1",
       "crm-dev01": "10.0.2.1", "legacy01": "10.0.3.3"}


def ep(w=None, ip=None, fqdn=None):
    d = {"ip": ip or IPS[w["name"]]}
    if fqdn:
        d["fqdn"] = fqdn
    if w:
        d["workload"] = w
    return d


def flow(src, dst, port, proto=6, n=1, decision="allowed", draft=None, process=None):
    """A traffic flow in the shape of the PCE's async query download.

    As on the PCE, ICMP flows have port 0 and icmp_type / icmp_code at the top level,
    and other protocols without ports, such as IGMP, have port 0."""
    f = {"src": src, "dst": dst, "service": {"proto": proto, "port": port if port is not None else 0},
         "num_connections": n, "policy_decision": decision, "flow_direction": "inbound",
         "state": "active", "timestamp_range": {"first_detected": "2026-11-20T01:00:00Z",
                                                "last_detected": "2026-12-20T01:00:00Z"}}
    if proto == 1:
        f["icmp_type"], f["icmp_code"] = 8, 0
    if process:
        f["service"]["process_name"], f["service"]["user_name"] = process, "svc"
    if draft:
        f["draft_policy_decision"] = draft
    return f


IP_LISTS = [
    {"href": "/orgs/1/sec_policy/draft/ip_lists/1", "name": "Any (0.0.0.0/0 and ::/0)",
     "ip_ranges": [{"from_ip": "0.0.0.0/0", "exclusion": False}, {"from_ip": "::/0", "exclusion": False}]},
    {"href": "/orgs/1/sec_policy/draft/ip_lists/2", "name": "External",
     "ip_ranges": [{"from_ip": "8.8.8.0/24", "exclusion": False}]},
    {"href": "/orgs/1/sec_policy/draft/ip_lists/3", "name": "Internal",
     "ip_ranges": [{"from_ip": "192.168.0.0/16", "exclusion": False},
                   {"from_ip": "192.168.100.0/24", "exclusion": True}]},
]


FLOWS = [
    flow(ep(CRM2), ep(CRM1), 5432, n=10, draft="allowed"),
    flow(ep(WEB), ep(CRM2), 8443, n=50, decision="potentially_blocked", draft="allowed"),
    flow(ep(WEB), ep(CRM2), 443, n=5, decision="potentially_blocked", draft="allowed"),
    flow(ep(CRM_DEV), ep(CRM2), 22, n=1, draft="allowed"),
    flow(ep(ip="192.168.9.9"), ep(CRM2), 8443, n=3, draft="potentially_blocked"),
    flow(ep(NOLABEL), ep(CRM1), None, proto=1, n=2, draft="allowed"),
    # outbound from CRM Prod
    flow(ep(CRM1), ep(WEB), 443, n=7, draft="allowed"),
    flow(ep(CRM2), ep(ip="8.8.8.8"), 53, proto=17, n=4, draft="blocked"),
    # remote access ports
    flow(ep(WEB), ep(CRM1), 445, n=6, draft="allowed"),
    flow(ep(CRM2), ep(CRM1), 3389, n=2, draft="allowed"),
    flow(ep(ip="10.9.9.9"), ep(CRM1), 3389, n=1, draft="blocked"),
]


# More made-up traffic with the shapes and edge cases seen in real PCE 26.40 traffic queries:
# repeated records for the same service, reply ports, port 0, ICMP with port 0, IGMP,
# unmanaged workloads without a hostname, custom label types, peers without a role or
# app label, IP lists with exclusions, IPv6, FQDN destinations, a port scan and the
# policy decision "unknown". All names, addresses and hrefs are made up.

L.update({
    "app_mon": {"href": "/orgs/1/labels/21", "key": "app", "value": "Monitor"},
    "app_bkp": {"href": "/orgs/1/labels/22", "key": "app", "value": "Backup"},
    "role_mon": {"href": "/orgs/1/labels/23", "key": "role", "value": "Mon"},
    "role_jump": {"href": "/orgs/1/labels/24", "key": "role", "value": "Jump"},
    "os_linux": {"href": "/orgs/1/labels/25", "key": "OS", "value": "Linux"},
})
MON = wl("mon01", "app_mon", "env_prod", "role_mon", "os_linux")
BKP = wl("bkp01", "app_bkp", "env_prod", managed=False, hostname=False)
JUMP = wl("jump01", "env_prod", "role_jump")
IPS.update({"mon01": "10.0.5.1", "bkp01": "10.0.6.1", "jump01": "10.0.7.1"})

IP_LISTS += [
    {"href": "/orgs/1/sec_policy/draft/ip_lists/4", "name": "Datacenter",
     "ip_ranges": [{"from_ip": "10.200.0.0/16", "exclusion": False}]},
    {"href": "/orgs/1/sec_policy/draft/ip_lists/5", "name": "Partner-v6",
     "ip_ranges": [{"from_ip": "2001:db8:10::/48", "exclusion": False}]},
]


def _rf(*a, **k):
    k.setdefault("draft", "allowed")
    return flow(*a, **k)


FLOWS += [
    # inside the app
    _rf(ep(CRM2), ep(CRM1), 5432, n=1000, process="postgres"),
    _rf(ep(CRM1), ep(CRM2), None, proto=1, n=10),
    # the same service in two records, consecutive ports, a reply port and port 0
    _rf(ep(WEB), ep(CRM2), 443, n=1200), _rf(ep(WEB), ep(CRM2), 443, n=300),
    *[_rf(ep(WEB), ep(CRM2), p, n=5) for p in (8080, 8081, 8082, 8083)],
    _rf(ep(WEB), ep(CRM2), 51515, n=2),
    _rf(ep(WEB), ep(CRM1), 0, n=3),
    # a peer with a custom label type, UDP, ICMP and IGMP
    _rf(ep(MON), ep(CRM1), 161, proto=17, n=500), _rf(ep(MON), ep(CRM2), 161, proto=17, n=500),
    _rf(ep(MON), ep(CRM1), None, proto=1, n=50), _rf(ep(MON), ep(CRM2), 9100, n=80),
    _rf(ep(MON), ep(CRM2), None, proto=2, n=4),
    # an unmanaged workload without a hostname or role, blocked by the PCE
    _rf(ep(BKP), ep(CRM1), 5432, n=20, decision="blocked", draft="blocked"),
    # a peer without an app label
    _rf(ep(JUMP), ep(CRM2), 22, n=4, draft="blocked"),
    # IP addresses: two in one IP list, one in an excluded range, IPv6, a port scan
    _rf(ep(ip="192.168.10.5"), ep(CRM2), 443, n=7), _rf(ep(ip="192.168.10.6"), ep(CRM2), 443, n=9),
    _rf(ep(ip="192.168.100.7"), ep(CRM2), 443, n=1, draft="blocked"),
    _rf(ep(ip="2001:db8:10::5"), ep(CRM2), 443, n=6),
    *[_rf(ep(ip="10.200.0.9"), ep(CRM1), p, n=1, decision="potentially_blocked",
          draft="potentially_blocked") for p in range(1, 121)],
    _rf(ep(ip="10.200.0.10"), ep(CRM1), 443, n=3, decision="unknown"),
    # outbound
    _rf(ep(CRM2), ep(WEB), 443, n=40),
    _rf(ep(CRM1), ep(BKP), 873, n=12),
    _rf(ep(CRM2), ep(ip="8.8.8.8", fqdn="dns.example.net"), 53, proto=17, n=30),
    _rf(ep(CRM2), ep(ip="8.8.8.8", fqdn="dns.example.net"), 53, n=2),
    _rf(ep(CRM2), ep(ip="203.0.113.50", fqdn="api.example.com"), 443, n=5, draft="blocked"),
    _rf(ep(CRM2), ep(ip="2001:db8:10::80"), 443, n=3),
    _rf(ep(CRM1), ep(NOLABEL), 514, proto=17, n=8, draft="blocked"),
]


def _match_side(f, side, include):
    groups = [g for g in include if g]
    if not groups:
        return True
    labels = {lb["href"] for lb in ((f.get(side) or {}).get("workload") or {}).get("labels", [])}
    return any(all(a["label"]["href"] in labels for a in g) for g in groups)


def _match_service(f, include):
    if not include:
        return True
    s = f.get("service") or {}
    return any(s.get("proto") == i.get("proto") and s.get("port") == i.get("port") for i in include)




class FakePCE(PCEClient):
    def __init__(self, existing_rule_sets=None, flows=None, workloads=None, ip_lists=None):
        super().__init__("https://pce.test:8443", 1, "api_x", "secret")
        self.poll_interval = 0
        self.retry_waits = (0, 0)
        self.network_waits = (0,)
        self.calls = []
        self.draft_rule_sets = existing_rule_sets or []
        self.deny = {}
        self.queries = {}
        self.next_id = 100
        self.flow_data = flows
        self.workload_data = workloads
        self.ip_list_data = ip_lists

    def _send(self, method, url, body=None, headers=None):
        u = urllib.parse.urlsplit(url)
        path = u.path[len("/api/v2"):]
        q = dict(urllib.parse.parse_qsl(u.query))
        self.calls.append((method, path, body))
        ok = lambda d, st=200: (st, {}, json.dumps(d))  # noqa: E731
        if method == "GET" and path == "/orgs/1/labels":
            return ok([lb for lb in L.values()
                       if (not q.get("key") or lb["key"] == q["key"])
                       and (not q.get("value") or q["value"] in lb["value"])])
        if method == "GET" and path == "/orgs/1/workloads":
            return ok(self.workload_data if self.workload_data is not None else [CRM1, CRM2])
        if method == "GET" and path == "/orgs/1/sec_policy/draft/rule_sets":
            return ok([r for r in self.draft_rule_sets
                       if not q.get("name") or q["name"] in r["name"]])
        if method == "GET" and path == "/orgs/1/sec_policy/draft/ip_lists":
            res = self.ip_list_data if self.ip_list_data is not None else IP_LISTS
            return ok([x for x in res if not q.get("name") or q["name"] in x["name"]])
        if method == "GET" and path.endswith("/deny_rules"):
            return ok(self.deny.get(path[:-len("/deny_rules")], []))
        if method == "POST" and path.endswith("/deny_rules"):
            self.next_id += 1
            return ok(dict(body, href=path + "/{}".format(self.next_id)), 201)
        if method == "GET" and path == "/orgs/1/sec_policy/draft/services":
            res = [{"href": "/orgs/1/sec_policy/draft/services/1", "name": "All Services",
                    "service_ports": [{"proto": -1}]},
                   {"href": "/orgs/1/sec_policy/draft/services/2", "name": "S-ICMP",
                    "service_ports": [{"proto": 1, "icmp_type": None, "icmp_code": None},
                                      {"proto": 58, "icmp_type": None, "icmp_code": None}]},
                   {"href": "/orgs/1/sec_policy/draft/services/3", "name": "Echo",
                    "service_ports": [{"proto": 1, "icmp_type": 8}]}]
            return ok([x for x in res if not q.get("name") or q["name"] in x["name"]])
        if method == "POST" and path == "/orgs/1/traffic_flows/async_queries":
            self.next_id += 1
            href = "/orgs/1/traffic_flows/async_queries/{}".format(self.next_id)
            self.queries[href] = body
            return ok({"href": href, "status": "queued"}, 202)
        if method == "GET" and path in self.queries:
            return ok({"href": path, "status": "completed"})
        if method == "GET" and path.endswith("/download"):
            b = self.queries[path[:-len("/download")]]
            return ok([f for f in (self.flow_data if self.flow_data is not None else FLOWS)
                       if _match_side(f, "src", b["sources"]["include"])
                       and _match_side(f, "dst", b["destinations"]["include"])
                       and _match_service(f, b["services"]["include"])])
        if method == "POST" and path == "/orgs/1/sec_policy/draft/rule_sets":
            self.next_id += 1
            rs = dict(body, href="/orgs/1/sec_policy/draft/rule_sets/{}".format(self.next_id),
                      rules=[])
            self.draft_rule_sets.append(rs)
            return ok(rs, 201)
        if method == "POST" and path.endswith("/sec_rules"):
            self.next_id += 1
            rule = dict(body, href=path + "/{}".format(self.next_id))
            for rs in self.draft_rule_sets:
                if rs["href"] + "/sec_rules" == path:
                    rs.setdefault("rules", []).append(rule)
            return ok(rule, 201)
        if method == "GET":
            for rs in self.draft_rule_sets:
                if rs["href"] == path:
                    return ok(rs)
        return (404, {}, "not found: {} {}".format(method, path))


def labels_of(actors):
    return {a["label"]["href"] for a in actors if "label" in a}


def store_existing(c, plan):
    """Store the planned rules as existing rules, as the PCE would after apply."""
    for rs in c.draft_rule_sets:
        keys = [k for k, v in plan["rulesets"].items() if v["name"] == rs["name"]]
        if not keys:
            continue
        mine = [r for r in plan["rules"] if r["ruleset"] == keys[0]]
        rs["rules"] = [rf.to_api_body(r["body"], "legacy") for r in mine if r["type"] == "allow"]
        c.deny[rs["href"]] = [rf.to_api_body(r["body"], "legacy", r["type"])
                              for r in mine if r["type"] != "allow"]


class TestSafetyGuard(unittest.TestCase):
    def test_blocks_provision_and_non_draft(self):
        for m, p in [("POST", "/orgs/1/sec_policy"),
                     ("POST", "/api/v2/orgs/1/sec_policy"),
                     ("POST", "/orgs/1/sec_policy/active/rule_sets"),
                     ("PUT", "/orgs/1/workloads/abc"),
                     ("PUT", "/orgs/1/workloads/bulk_update"),
                     ("DELETE", "/orgs/1/labels/1"),
                     ("POST", "/orgs/1/sec_policy/draft"),
                     ("PUT", "/orgs/1/traffic_flows/async_queries/abc"),
                     ("PUT", "/orgs/1/sec_policy/draft/../active/rule_sets/1"),
                     ("PUT", "/orgs/1/sec_policy/draft/%2E%2E/active/rule_sets/1")]:
            with self.assertRaises(WriteBlockedError, msg=p):
                check_write_allowed(m, p)

    def test_allows_draft_and_traffic(self):
        check_write_allowed("POST", "/orgs/1/sec_policy/draft/rule_sets")
        check_write_allowed("POST", "/api/v2/orgs/1/sec_policy/draft/rule_sets/5/deny_rules")  # the guard allows any path under the draft policy
        check_write_allowed("POST", "/orgs/1/traffic_flows/async_queries")
        check_write_allowed("PUT", "/orgs/1/traffic_flows/async_queries/ab12-cd/update_rules")
        check_write_allowed("GET", "/orgs/1/sec_policy")

    def test_draft_can_only_be_added_to(self):
        for m, p in [("PUT", "/orgs/1/sec_policy/draft/rule_sets/5"),
                     ("PUT", "/orgs/1/sec_policy/draft/rule_sets/5/sec_rules/9"),
                     ("PATCH", "/orgs/1/sec_policy/draft/rule_sets/5"),
                     ("DELETE", "/orgs/1/sec_policy/draft/rule_sets/5"),
                     ("DELETE", "/orgs/1/sec_policy/draft/rule_sets/5/sec_rules/9"),
                     ("DELETE", "/api/v2/orgs/1/sec_policy/draft/ip_lists/3")]:
            with self.assertRaises(WriteBlockedError, msg="{} {}".format(m, p)):
                check_write_allowed(m, p)
        c = FakePCE()
        with self.assertRaises(WriteBlockedError):
            c.request("DELETE", "/orgs/1/sec_policy/draft/rule_sets/5")
        self.assertEqual(c.calls, [])

    def test_traffic_query_writes_still_allowed(self):
        check_write_allowed("PUT", "/orgs/1/traffic_flows/async_queries/ab12-cd/update_rules")
        check_write_allowed("DELETE", "/orgs/1/traffic_flows/async_queries/ab12-cd")
        c = FakePCE()
        rf.verify(c, "CRM", "Prod")
        methods = {m for m, p, b in c.calls if "/traffic_flows/async_queries" in p}
        self.assertIn("POST", methods)
        self.assertIn("DELETE", methods)

    def test_client_never_sends_blocked(self):
        c = FakePCE()
        with self.assertRaises(WriteBlockedError):
            c.post("/orgs/1/sec_policy", {"update_description": "x"})
        self.assertEqual(c.calls, [])


class TestRingfencePlan(unittest.TestCase):
    def test_plan_role_granular(self):
        c = FakePCE()
        plan = rf.build_plan(c, "CRM", "Prod", pce_url="https://pce.test:8443")
        main = plan["main_ruleset"]
        self.assertEqual(plan["rulesets"][main]["name"], "CRM | Prod")
        self.assertEqual(plan["rulesets"][main]["scopes"],
                         [[{"label": {"href": H["app_crm"]}}, {"label": {"href": H["env_prod"]}}]])
        self.assertTrue(all(r["type"] == "allow" for r in plan["rules"]))  # no deny rules
        got = [(plan["rulesets"][r["ruleset"]]["name"], r["summary"]) for r in plan["rules"]]
        self.assertEqual(got, [
            ("CRM | Prod", "[allow] All Workloads -> All Workloads : All Services (intra-scope)"),
            ("CRM | Prod", "[check: was blocked] [allow] app=Backup AND env=Prod -> role=DB : 5432/TCP (extra-scope)"),
            ("CRM | Prod", "[allow] app=CRM AND env=Dev -> role=AP : 22/TCP (extra-scope)"),
            ("CRM | Prod", "[allow] app=Monitor AND env=Prod AND role=Mon -> role=AP : 9100/TCP, 161/UDP (extra-scope)"),
            ("CRM | Prod", "[allow] app=Monitor AND env=Prod AND role=Mon -> role=DB : S-ICMP, 161/UDP (extra-scope)"),
            ("CRM | Prod", "[allow] app=Web AND env=Prod AND role=Web -> role=AP : "
                           "443/TCP, 8080-8083/TCP, 8443/TCP (extra-scope)"),
            ("CRM | Prod", "[check: ports 49152+] [allow] app=Web AND env=Prod AND role=Web -> role=AP : "
                           "51515/TCP (extra-scope)"),
            ("CRM | Prod", "[allow] app=Web AND env=Prod AND role=Web -> role=DB : 445/TCP (extra-scope)"),
            ("CRM | Prod", "[disabled: possible scan, 120 ports] [allow] IP list:Datacenter -> role=DB : "
                           "1-120/TCP (extra-scope)"),
            ("CRM | Prod", "[allow] IP list:Datacenter -> role=DB : 443/TCP (extra-scope)"),
            ("CRM | Prod", "[allow] IP list:Internal -> role=AP : 443/TCP, 8443/TCP (extra-scope)"),
            ("CRM | Prod", "[allow] IP list:Partner-v6 -> role=AP : 443/TCP (extra-scope)"),
            ("CRM | Prod", "[allow] role=AP -> IP list:External : 53/TCP, 53/UDP (intra-scope)"),
            ("CRM | Prod", "[allow] role=AP -> IP list:Partner-v6 : 443/TCP (intra-scope)"),
            ("Backup | Prod", "[allow] app=CRM AND env=Prod AND role=DB -> All Workloads : 873/TCP (extra-scope)"),
            ("Web | Prod", "[allow] app=CRM AND env=Prod AND role=AP -> role=Web : 443/TCP (extra-scope)"),
            ("Web | Prod", "[allow] app=CRM AND env=Prod AND role=DB -> role=Web : 443/TCP (extra-scope)"),
        ])
        r = {x["id"]: x for x in plan["rules"]}
        self.assertEqual(r["1"]["body"]["ingress_services"][0]["href"], "/orgs/1/sec_policy/draft/services/1")
        # the PCE rejects {"proto": 1} with HTTP 406, so ICMP uses a service
        self.assertIn({"href": "/orgs/1/sec_policy/draft/services/2", "name": "S-ICMP"},
                      r["5"]["body"]["ingress_services"])
        # the custom label type OS does not go into the rule
        self.assertNotIn(L["os_linux"]["href"], labels_of(r["5"]["body"]["consumers"]))
        # the same service in two records is summed
        self.assertEqual(r["6"]["evidence"]["services"]["443/TCP"], 1505)
        # ports 49152+ get a rule of their own, with only their own traffic as evidence
        self.assertEqual(r["7"]["evidence"]["services"], {"51515/TCP": 2})
        self.assertNotIn("51515/TCP", r["6"]["evidence"]["services"])
        self.assertTrue(r["7"]["body"]["description"].startswith("[illumio-rf] inbound from app=Web"))
        self.assertIn("(ports 49152+)", r["7"]["body"]["description"])
        # two IP addresses in one IP list share a rule
        self.assertEqual(r["11"]["evidence"]["peer_ips"], ["192.168.10.5", "192.168.10.6", "192.168.9.9"])
        self.assertEqual(rf.to_api_body(r["13"]["body"], "legacy")["providers"],
                         [{"ip_list": {"href": "/orgs/1/sec_policy/draft/ip_lists/2"}}])
        self.assertFalse(r["13"]["body"]["unscoped_consumers"])
        # outbound rules go into the destination app's policy and name the target app as consumer
        self.assertEqual(labels_of(r["17"]["body"]["consumers"]), {H["app_crm"], H["env_prod"], H["role_db"]})
        self.assertTrue(r["17"]["body"]["unscoped_consumers"])
        # peers without labels and IP addresses in no IP list get no rule
        self.assertEqual([(m["direction"], m["peer"], m.get("peer_ips")) for m in plan["manual_review"]], [
            ("inbound", "env=Prod,role=Jump", None),
            ("inbound", "workload legacy01", None),
            ("outbound", "workload legacy01", None),
            ("inbound", "10.9.9.9", ["10.9.9.9"]),
            ("inbound", "192.168.100.7", ["192.168.100.7"]),
            ("outbound", "api.example.com", ["203.0.113.50"]),  # named by its FQDN
        ])
        notes = " ".join(plan["notes"])
        self.assertIn("Skipped 1 services on port 0", notes)
        self.assertIn("No service found for IGMP", notes)
        # the only writes are the tool's own traffic queries
        writes = [(m, p) for m, p, _ in c.calls if m != "GET"]
        self.assertEqual([w for w in writes if w[0] == "POST"],
                         [("POST", "/orgs/1/traffic_flows/async_queries")] * 2)
        self.assertEqual([w for w in writes if w[0] != "POST"],
                         [("DELETE", "/orgs/1/traffic_flows/async_queries/101"),
                          ("DELETE", "/orgs/1/traffic_flows/async_queries/102")])
        json.dumps(plan)

    def test_plan_no_role(self):
        c = FakePCE()
        plan = rf.build_plan(c, "CRM", "Prod", use_role=False, direction="in")
        web = [r for r in plan["rules"] if "app=Web" in r["body"]["description"]][0]["body"]
        self.assertEqual(web["providers"], [{"actors": "ams"}])
        self.assertEqual(labels_of(web["consumers"]), {H["app_web"], H["env_prod"]})
        self.assertEqual(web["ingress_services"], [{"proto": 6, "port": 443},
                                                   {"proto": 6, "port": 445},
                                                   {"proto": 6, "port": 8080, "to_port": 8083},
                                                   {"proto": 6, "port": 8443}])

    def test_exact_label_match(self):
        c = FakePCE()
        app, env = rf.resolve_scope(c, "CRM", "Prod")
        self.assertEqual(app["href"], H["app_crm"])  # not confused with CRM2

    def test_apply_twice_adds_nothing_new(self):
        c = FakePCE()
        plan = rf.build_plan(c, "CRM", "Prod")
        first = rf.apply_plan(c, plan, log=lambda *a: None)
        self.assertEqual(len(first["rules"]), len(plan["rules"]))
        c.calls.clear()
        second = rf.apply_plan(c, plan, log=lambda *a: None)
        self.assertEqual(second["rules"], [])
        self.assertFalse([p for m, p, b in c.calls if m == "POST"])

    def test_existing_scope_ruleset_reused(self):
        web_rs = {"name": "Web | Prod", "href": "/orgs/1/sec_policy/draft/rule_sets/50",
                  "scopes": [[{"label": {"href": H["app_web"]}}, {"label": {"href": H["env_prod"]}}]],
                  "rules": []}
        c = FakePCE(existing_rule_sets=[web_rs])
        plan = rf.build_plan(c, "CRM", "Prod")
        out = [x for x in plan["rules"] if x["kind"] == "outbound" and "role=Web" in x["summary"]][0]
        self.assertEqual(plan["rulesets"][out["ruleset"]]["existing_href"], web_rs["href"])
        c.calls.clear()
        res = rf.apply_plan(c, plan, log=lambda *a: None)
        created = [b["name"] for m, p, b in c.calls
                   if m == "POST" and p == "/orgs/1/sec_policy/draft/rule_sets"]
        self.assertEqual(created, ["CRM | Prod", "Backup | Prod"])
        self.assertIn(web_rs["href"] + "/sec_rules",
                      [p for m, p, b in c.calls if m == "POST"])
        self.assertEqual(len(res["rules"]), len(plan["rules"]))

    def test_apply_draft_only_and_idempotent(self):
        c = FakePCE()
        plan = rf.build_plan(c, "CRM", "Prod")
        c.calls.clear()
        rf.apply_plan(c, plan, log=lambda *a: None)
        for m, p, body in c.calls:
            if m != "GET":
                self.assertIn("/sec_policy/draft/", p)
        for m, p, b in c.calls:
            if p.endswith("/sec_rules"):
                for a in b["consumers"] + b["providers"]:
                    if "label" in a:
                        self.assertEqual(set(a["label"]), {"href"})
        store_existing(c, plan)
        plan2 = rf.build_plan(c, "CRM", "Prod")
        self.assertEqual(plan2["rules"], [])
        self.assertTrue(all(v["existing_href"] for v in plan2["rulesets"].values()))


class TestVerify(unittest.TestCase):
    def test_verify(self):
        c = FakePCE()
        res = rf.verify(c, "CRM", "Prod")
        self.assertEqual({w["hostname"]: w["enforcement"] for w in res["workloads"]},
                         {"crm-db01": "Full", "crm-ap01": "Selective"})
        self.assertEqual(res["not_full_count"], 1)
        self.assertTrue(res["draft_available"])
        blocked = {(b["src"], b["dst"], b["service"]) for b in res["would_block"]}
        scan = {("10.200.0.9", "crm-db01", "{}/TCP".format(p)) for p in range(1, 121)}
        self.assertEqual(blocked - scan, {
            ("192.168.9.9", "crm-ap01", "8443/TCP"),
            ("crm-ap01", "8.8.8.8", "53/UDP"),
            ("10.9.9.9", "crm-db01", "3389/TCP"),
            ("bkp01", "crm-db01", "5432/TCP"),  # an unmanaged workload without a hostname, by name
            ("jump01", "crm-ap01", "22/TCP"),
            ("192.168.100.7", "crm-ap01", "443/TCP"),
            ("crm-ap01", "203.0.113.50", "443/TCP"),
            ("crm-db01", "legacy01", "514/UDP")})
        self.assertTrue(scan <= blocked)
        self.assertTrue(all(p.startswith("/orgs/1/traffic_flows/async_queries/")
                            for m, p, b in c.calls if m == "DELETE"))
        self.assertEqual([m for m, p, b in c.calls if m not in ("GET", "POST", "DELETE")], [])


class TestTLSError(unittest.TestCase):
    def test_certificate_error_stops_without_retry(self):
        import ssl
        import urllib.error
        import urllib.request
        from illumio_rf.client import PCEError
        calls = []

        def fake_urlopen(*a, **k):
            calls.append(1)
            raise urllib.error.URLError(ssl.SSLCertVerificationError("certificate verify failed"))
        orig = urllib.request.urlopen
        urllib.request.urlopen = fake_urlopen
        try:
            c = PCEClient("pce.example.com:8443", 1, "k", "s")
            c.network_waits = (0,)
            with self.assertRaises(PCEError) as cm:
                c.get("/orgs/1/labels")
        finally:
            urllib.request.urlopen = orig
        self.assertEqual(len(calls), 1)
        self.assertIn("ILLUMIO_CA_BUNDLE", str(cm.exception))


class TestMisc(unittest.TestCase):
    def test_parse_service_spec(self):
        self.assertIsNone(rf.parse_service_spec("all"))
        self.assertEqual(rf.parse_service_spec("443/tcp,53/udp,icmp,1000-2000/tcp,8080"),
                         [{"proto": 6, "port": 443}, {"proto": 17, "port": 53}, {"proto": 1},
                          {"proto": 6, "port": 1000, "to_port": 2000}, {"proto": 6, "port": 8080}])
        with self.assertRaises(ValueError):
            rf.parse_service_spec("22/sctpx")

    def test_policy_with_other_name_is_not_reused(self):
        other = {"name": "Web Prod policy", "href": "/orgs/1/sec_policy/draft/rule_sets/50",
                 "scopes": [[{"label": {"href": H["app_web"]}}, {"label": {"href": H["env_prod"]}}]],
                 "rules": []}
        plan = rf.build_plan(FakePCE(existing_rule_sets=[other]), "CRM", "Prod")
        out = [x for x in plan["rules"] if x["kind"] == "outbound" and "role=Web" in x["summary"]][0]
        self.assertIsNone(plan["rulesets"][out["ruleset"]]["existing_href"])
        self.assertEqual(plan["rulesets"][out["ruleset"]]["name"], "Web | Prod")
        self.assertTrue(any("Web Prod policy" in n for n in plan["notes"]))

    def test_policy_with_several_scopes_is_not_used(self):
        multi = {"name": "CRM | Prod", "href": "/orgs/1/sec_policy/draft/rule_sets/51",
                 "scopes": [[{"label": {"href": H["app_crm"]}}, {"label": {"href": H["env_prod"]}}],
                            [{"label": {"href": H["app_crm"]}}, {"label": {"href": H["env_dev"]}}]],
                 "rules": []}
        with self.assertRaises(rf.PolicyConflict):
            rf.build_plan(FakePCE(existing_rule_sets=[multi]), "CRM", "Prod")

    def test_other_app_policy_conflict_leaves_out_its_rules(self):
        web = {"name": "Web | Prod", "href": "/orgs/1/sec_policy/draft/rule_sets/52",
               "scopes": [[{"label": {"href": H["app_web"]}}]], "rules": []}
        plan = rf.build_plan(FakePCE(existing_rule_sets=[web]), "CRM", "Prod")
        self.assertFalse([x for x in plan["rules"] if x["kind"] == "outbound" and "role=Web" in x["summary"]])
        self.assertTrue([x for x in plan["rules"] if x["kind"] == "outbound" and "Backup" in
                         plan["rulesets"][x["ruleset"]]["name"]])  # other apps are not affected
        self.assertTrue(any("Left out the outbound rules" in n for n in plan["notes"]))

    def test_apply_stop_keeps_partial_result(self):
        c = FakePCE()
        plan = rf.build_plan(c, "CRM", "Prod")
        orig, n = c._send, {"posts": 0}

        def send(m, u, b=None, h=None):
            if m == "POST" and u.endswith("/sec_rules"):
                n["posts"] += 1
                if n["posts"] == 3:
                    return 500, {}, "boom"
            return orig(m, u, b, h)
        c._send = send
        with self.assertRaises(rf.ApplyStopped) as cm:
            rf.apply_plan(c, plan, log=lambda *a: None)
        self.assertEqual(len(cm.exception.partial["rules"]), 2)
        self.assertEqual(cm.exception.partial["stopped_at"], plan["rules"][2]["id"])

    def test_auto_schema_refuses_unknown(self):
        c = FakePCE(existing_rule_sets=[{"name": "x", "href": "/orgs/1/sec_policy/draft/rule_sets/9",
                                         "scopes": [[]],
                                         "rules": [{"providers": [], "destinations": []}]}])
        plan = rf.build_plan(c, "CRM", "Prod", use_traffic=False)
        with self.assertRaises(rf.PCEError):
            rf.apply_plan(c, plan, log=lambda *a: None)


class TestPCEBehaviour(unittest.TestCase):
    """Behaviour of the PCE API that the tool depends on."""

    def test_total_count_is_unfiltered_no_false_warning(self):
        # X-Total-Count is the unfiltered total. Warn only when max_results is reached
        import io
        import contextlib
        c = FakePCE()
        c._send = lambda m, u, b=None, h=None: (200, {"X-Total-Count": "86"}, json.dumps([L["role_db"]]))
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            c.labels(key="role")
        self.assertEqual(buf.getvalue(), "")
        c._send = lambda m, u, b=None, h=None: (200, {"X-Total-Count": "86"}, json.dumps([L["role_db"]] * 2))
        with contextlib.redirect_stderr(buf):
            c.get_collection("/orgs/1/labels", max_results=2)
        self.assertIn("[warning]", buf.getvalue())

    def test_verify_notes_flow_limit(self):
        res = rf.verify(FakePCE(), "CRM", "Prod", max_results=1)
        self.assertTrue(any("limit of 1 flows" in n for n in res["notes"]))

    def test_peer_without_env_label_is_listed_for_review(self):
        import copy
        f = copy.deepcopy([x for x in FLOWS if x["src"].get("workload", {}).get("hostname") == "web01"][0])
        f["src"]["workload"]["labels"] = [lb for lb in f["src"]["workload"]["labels"] if lb["key"] == "app"]
        f["src"]["workload"]["hostname"] = "noenv01"
        plan = rf.build_plan(FakePCE(flows=[f]), "CRM", "Prod")
        self.assertFalse([r for r in plan["rules"] if r["kind"] == "inbound"], "no rule for app=Web in every env")
        rv = [m for m in plan["manual_review"] if m["peer"] == "app=Web"]
        self.assertEqual(len(rv), 1)
        self.assertIn("env label", rv[0]["hint"])
        # without --env the scope has no env, so the env label is not needed
        plan = rf.build_plan(FakePCE(flows=[f]), "CRM", None)
        self.assertTrue([r for r in plan["rules"] if r["kind"] == "inbound"])

    def test_peer_without_app_label_is_listed_for_review(self):
        c = FakePCE()
        orig = c._send

        def send(m, u, b=None, h=None):
            st, hd, text = orig(m, u, b, h)
            if m == "GET" and u.endswith("/download") and text:
                flows = json.loads(text)
                for f in flows:
                    for side in ("src", "dst"):
                        w = (f.get(side) or {}).get("workload")
                        if w and (w.get("hostname") or "").startswith("web"):
                            w["labels"] = [lb for lb in w["labels"] if lb["key"] != "app"]
                text = json.dumps(flows)
            return st, hd, text
        c._send = send
        plan = rf.build_plan(c, "CRM", "Prod")
        def labels_without_app(actors):
            keys = {a["label"]["key"] for a in actors if "label" in a}
            return keys and "app" not in keys
        self.assertFalse([r for r in plan["rules"] if r["kind"] in ("inbound", "outbound")
                          and labels_without_app(r["body"]["consumers"] if r["direction"] == "in"
                                                 else r["body"]["providers"])])
        noapp = [m for m in plan["manual_review"] if "role=Web" in m["peer"]]
        self.assertTrue(noapp and all("no app label" in m["hint"] for m in noapp))

    def test_network_errors_retry_reads_only(self):
        c = FakePCE()
        orig, fails = c._send, {"n": 0}

        def send(m, u, b=None, h=None):
            if fails["n"] < 2:
                fails["n"] += 1
                return (0, {}, "timed out") if fails["n"] == 1 else (503, {}, "")
            return orig(m, u, b, h)
        c._send = send
        self.assertTrue(c.labels(key="app"))
        c._send = lambda m, u, b=None, h=None: (0, {}, "timed out")
        with self.assertRaises(rf.PCEError) as cm:
            c.post("/orgs/1/sec_policy/draft/rule_sets", {"name": "x"})
        self.assertIn("no answer", str(cm.exception))

    def test_traffic_query_that_disappears_is_retried(self):
        c = FakePCE()
        orig, gone = c._send, {"n": 0}

        def send(m, u, b=None, h=None):
            path = urllib.parse.urlsplit(u).path
            if m == "GET" and "/async_queries/" in path and not path.endswith("/download") and gone["n"] == 0:
                gone["n"] += 1
                return 404, {}, "404"
            return orig(m, u, b, h)
        c._send = send
        import io
        import contextlib
        with contextlib.redirect_stderr(io.StringIO()):
            res = rf.verify(c, "CRM", "Prod")
        self.assertEqual(gone["n"], 1)
        self.assertTrue(res["flow_count"])

    def test_blocked_traffic_is_marked(self):
        c = FakePCE()
        orig = c._send

        def send(m, u, b=None, h=None):
            st, hd, text = orig(m, u, b, h)
            if m == "GET" and u.endswith("/download") and text:
                flows = json.loads(text)
                for f in flows:
                    f["policy_decision"] = "blocked"
                text = json.dumps(flows)
            return st, hd, text
        c._send = send
        plan = rf.build_plan(c, "CRM", "Prod")
        traffic_rules = [r for r in plan["rules"] if r["direction"] != "intra"]
        self.assertTrue(traffic_rules)
        self.assertTrue(all("[check: was blocked]" in r["summary"] for r in traffic_rules))
        self.assertTrue(any("was blocked" in n for n in plan["notes"]))

    def test_plan_age(self):
        from illumio_rf import cli
        self.assertEqual(cli._plan_age_days({"generated_at": rf._now_iso()}), 0)
        self.assertGreater(cli._plan_age_days({"generated_at": "2020-01-01T00:00:00Z"}), 7)
        self.assertIsNone(cli._plan_age_days({}))

    def test_dynamic_ports_are_marked(self):
        pb = rf.PlanBuilder(FakePCE(), use_role=False)
        key = pb.add_named_ruleset("main", "X", [[]], "", "application")
        for port in (443, 49669):
            pb.add(key, "in", "allow", "inbound", {"description": "d", "providers": [{"actors": "ams"}],
                                                    "consumers": [{"actors": "ams"}],
                                                    "ingress_services": [{"proto": 6, "port": port}]},
                   {"services": {"{}/TCP".format(port): 1}})
        self.assertFalse(pb.rules[0]["summary"].startswith("[check"))
        self.assertTrue(pb.rules[1]["summary"].startswith("[check: ports 49152+]"))
        self.assertTrue(pb.rules[1]["evidence"]["dynamic_ports"])

    def test_dynamic_ports_get_a_rule_of_their_own(self):
        pb = rf.PlanBuilder(FakePCE(), use_role=False)
        key = pb.add_named_ruleset("main", "X", [[]], "", "application")
        pb.add(key, "in", "allow", "inbound", {"description": "d", "providers": [{"actors": "ams"}],
                                                "consumers": [{"actors": "ams"}],
                                                "ingress_services": [{"proto": 6, "port": 443},
                                                                     {"proto": 17, "port": 50001},
                                                                     {"proto": 6, "port": 60000}]},
               {"services": {"443/TCP": 9, "60000/TCP": 1, "50001/UDP": 2}})
        self.assertEqual([r["body"]["ingress_services"] for r in pb.rules],
                         [[{"proto": 6, "port": 443}], [{"proto": 17, "port": 50001}, {"proto": 6, "port": 60000}]])
        self.assertEqual(pb.rules[0]["evidence"]["services"], {"443/TCP": 9})
        self.assertEqual(pb.rules[1]["evidence"]["services"], {"60000/TCP": 1, "50001/UDP": 2})
        self.assertFalse(pb.rules[0]["summary"].startswith("[check"))
        self.assertTrue(pb.rules[1]["summary"].startswith("[check: ports 49152+]"))

    def test_large_collection_is_read_with_async_job(self):
        c = FakePCE()
        items = [{"href": "/orgs/1/workloads/{}".format(i)} for i in range(650)]
        seen = []

        def send(m, u, b=None, h=None):
            path = urllib.parse.urlsplit(u).path[len("/api/v2"):]
            seen.append((m, path, (h or {}).get("Prefer")))
            if path == "/orgs/1/workloads" and (h or {}).get("Prefer") == "respond-async":
                return 202, {"Location": "/api/v2/orgs/1/jobs/j1", "Retry-After": "0"}, ""
            if path == "/orgs/1/workloads":
                return 200, {"X-Total-Count": "650"}, json.dumps(items[:500])
            if path == "/orgs/1/jobs/j1":
                return 200, {}, json.dumps({"href": "/orgs/1/jobs/j1", "status": "done",
                                            "result": {"href": "/orgs/1/datafiles/d1"}})
            if path == "/orgs/1/datafiles/d1":
                return 200, {}, json.dumps(items)
            return 404, {}, ""
        c._send = send
        self.assertEqual(len(c.workloads()), 650)
        self.assertTrue(all(m == "GET" for m, _, _ in seen))

    def test_large_collection_async_failure_warns(self):
        import io
        import contextlib
        c = FakePCE()
        items = [{"href": "/orgs/1/labels/{}".format(i)} for i in range(500)]
        c._send = lambda m, u, b=None, h=None: (200, {}, json.dumps(items))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            got = c.get_collection("/orgs/1/labels")
        self.assertEqual(len(got), 500)
        self.assertIn("async job", err.getvalue())

    def test_write_guard_allows_deleting_only_traffic_queries(self):
        from illumio_rf.client import check_write_allowed, WriteBlockedError
        check_write_allowed("DELETE", "/orgs/1/traffic_flows/async_queries/ab12-cd34")
        for path in ("/orgs/1/workloads/1", "/orgs/1/labels/1", "/orgs/1/traffic_flows/async_queries",
                     "/orgs/1/sec_policy/active/rule_sets/1"):
            with self.assertRaises(WriteBlockedError):
                check_write_allowed("DELETE", path)

    def test_failed_traffic_query_is_retried_once(self):
        import io
        import contextlib
        c = FakePCE()
        orig, state = c._send, {"n": 0}

        def send(m, u, b=None, h=None):
            path = urllib.parse.urlsplit(u).path[len("/api/v2"):]
            if m == "GET" and path in c.queries and state["n"] == 0:
                state["n"] += 1
                return 200, {}, json.dumps({"href": path, "status": "failed", "error": "busy"})
            return orig(m, u, b, h)
        c._send = send
        with contextlib.redirect_stderr(io.StringIO()) as err:
            flows = c.traffic_query([[]], [[]], "2026-01-01T00:00:00Z", "2026-01-02T00:00:00Z")
        self.assertTrue(flows)
        self.assertIn("busy", err.getvalue())

    def test_scope_with_exclusion_not_reused(self):
        real_scope = [[{"label": {"href": H["app_crm"]}, "exclusion": False},
                       {"label": {"href": H["env_prod"]}, "exclusion": False}]]
        excl_scope = [[{"label": {"href": H["app_crm"]}, "exclusion": True},
                       {"label": {"href": H["env_prod"]}, "exclusion": False}]]
        self.assertEqual(rf._scope_key(real_scope[0]), frozenset([H["app_crm"], H["env_prod"]]))
        self.assertIsNone(rf._scope_key(excl_scope[0]))
        self.assertEqual(rf._api_actor({"label": {"href": "x"}, "exclusion": False}), {"label": {"href": "x"}})
        self.assertEqual(rf._api_actor({"label": {"href": "x"}, "exclusion": True}),
                         {"label": {"href": "x"}, "exclusion": True})

    def test_high_ports_not_ruled(self):
        flows = [flow(ep(WEB), ep(CRM2), 161, proto=17, n=3),
                 flow(ep(WEB), ep(CRM2), 52051, proto=17, n=3)]
        an = rf.analyze_flows(flows, {"app": H["app_crm"], "env": H["env_prod"]}, "in",
                              max_port=32767)
        svcs = [s for g in an["groups"].values() for s in g["services"]]
        self.assertEqual(svcs, [(161, 17)])
        self.assertEqual(an["high_ports"], {(52051, 17): 3})
        an = rf.analyze_flows([flow(ep(WEB), ep(CRM2), 0, proto=17, n=2)],
                              {"app": H["app_crm"], "env": H["env_prod"]}, "in")
        self.assertEqual(an["groups"], {})
        self.assertEqual(an["high_ports"], {(0, 17): 2})

    def test_verify_unmanaged(self):
        c = FakePCE()
        um = dict(CRM2, managed=False, enforcement_mode="visibility_only")
        um.pop("ven")
        orig = c._send

        def send(m, u, b=None, h=None):
            if urllib.parse.urlsplit(u).path == "/api/v2/orgs/1/workloads":
                return 200, {}, json.dumps([dict(CRM1, managed=True), um])
            return orig(m, u, b, h)
        c._send = send
        res = rf.verify(c, "CRM", "Prod")
        rows = {w["hostname"]: w for w in res["workloads"]}
        self.assertEqual(rows["crm-ap01"]["enforcement"], "-")
        self.assertFalse(rows["crm-ap01"]["managed"])
        self.assertEqual(res["not_full_count"], 0)  # unmanaged workloads are not counted, crm-db01 is Full

    def test_rule_description_has_provenance(self):
        c = FakePCE()
        plan = rf.build_plan(c, "CRM", "Prod", days=35)
        for r in plan["rules"]:
            d = r["body"]["description"]
            self.assertIn("illumio-rf v", d)
            self.assertRegex(d, r"traffic \d{4}-\d\d-\d\d\.\.\d{4}-\d\d-\d\d \(35d\)")
            self.assertEqual(rf.to_api_body(r["body"], "legacy")["description"], d)
        plan = rf.build_plan(c, "CRM", "Prod", use_traffic=False)
        self.assertNotIn("traffic", plan["rules"][0]["body"]["description"])

    def test_config_accepts_illumio_pce(self):
        from illumio_rf.config import load_config
        env = {"ILLUMIO_PCE": "pce.test:443", "ILLUMIO_API_KEY": "k", "ILLUMIO_API_SECRET": "s"}
        saved = {k: os.environ.get(k) for k in list(env) + ["ILLUMIO_PCE_URL"]}
        cwd = os.getcwd()
        try:
            os.environ.pop("ILLUMIO_PCE_URL", None)
            os.environ.update(env)
            os.chdir(os.path.dirname(__file__))  # a folder without illumio.ini
            cfg = load_config()
            self.assertEqual(cfg["url"], "https://pce.test:443")
        finally:
            os.chdir(cwd)
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v


class TestPeersWithoutLabels(unittest.TestCase):
    def test_iplist_matcher(self):
        m = rf.IPListMatcher([
            {"href": "a", "name": "Any", "ip_ranges": [{"from_ip": "0.0.0.0/0"}]},
            {"href": "b", "name": "LAN", "ip_ranges": [{"from_ip": "10.0.0.0/8"},
                                                     {"from_ip": "10.9.0.0/16", "exclusion": True}]},
            {"href": "c", "name": "Range", "ip_ranges": [{"from_ip": "10.1.1.10", "to_ip": "10.1.1.20"}]},
            {"href": "d", "name": "FQDN only", "fqdns": [{"fqdn": "x"}], "ip_ranges": []},
        ])
        self.assertEqual(m.match("10.1.1.15")["name"], "Range")
        self.assertEqual(m.match("10.2.0.1")["name"], "LAN")
        self.assertIsNone(m.match("10.9.0.1"))  # excluded range; the catch-all list is never used
        self.assertEqual(m.match("2001:db8::1"), None)
        self.assertEqual(m.match("not-an-ip"), None)

    def test_outbound_to_unlabeled_and_noapp(self):
        c = FakePCE()
        noapp = wl("nas01", "role_db")
        FLOWS.append(flow(ep(CRM1), ep(NOLABEL), 873, n=2))
        FLOWS.append(flow(ep(CRM1), ep(noapp, ip="10.0.5.5"), 2049, n=3))
        try:
            plan = rf.build_plan(c, "CRM", "Prod", direction="out")
        finally:
            del FLOWS[-2:]
        self.assertFalse([x for x in plan["rules"]
                          if any("workload" in a for a in x["body"]["providers"] + x["body"]["consumers"])])
        self.assertFalse([k for k, v in plan["rulesets"].items() if v["name"].endswith("outbound")])
        peers = sorted(m["peer"] for m in plan["manual_review"] if m["direction"] == "outbound")
        self.assertEqual(peers, ["api.example.com", "role=DB", "workload legacy01"])

class TestRangesAndScan(unittest.TestCase):
    def test_svc_list_merges_consecutive_ports(self):
        svcs = {(22, 6): 1, (23, 6): 1, (24, 6): 1, (80, 6): 1, (161, 17): 1, (162, 17): 1, (None, 1): 1}
        self.assertEqual(rf._svc_list(svcs), [{"proto": 1}, {"proto": 6, "port": 22, "to_port": 24},
                                              {"proto": 6, "port": 80},
                                              {"proto": 17, "port": 161, "to_port": 162}])
        self.assertEqual(rf.svc_str({"proto": 6, "port": 22, "to_port": 24}), "22-24/TCP")
        self.assertEqual(rf._api_service({"proto": 6, "port": 22, "to_port": 24}),
                         {"port": 22, "to_port": 24, "proto": 6})

    def test_scan_like_peer_becomes_disabled_rule(self):
        c = FakePCE()
        scan = [flow(ep(ip="192.168.9.50"), ep(CRM2), p, n=1) for p in range(1, 151)]
        FLOWS.extend(scan)
        try:
            plan = rf.build_plan(c, "CRM", "Prod", direction="in")
        finally:
            del FLOWS[-len(scan):]
        s = [r for r in plan["rules"] if (r["evidence"] or {}).get("scan_suspect")
             and r["evidence"]["peer_ips"] == ["192.168.9.50"]]
        self.assertEqual(len(s), 1)
        self.assertFalse(s[0]["body"]["enabled"])
        self.assertFalse(rf.to_api_body(s[0]["body"], "legacy")["enabled"])
        self.assertIn({"proto": 6, "port": 1, "to_port": 150}, s[0]["body"]["ingress_services"])
        self.assertTrue(s[0]["body"]["description"].startswith("[scan?] "))
        self.assertEqual(s[0]["evidence"]["peer_ips"], ["192.168.9.50"])
        # normal 8443 traffic from the same Internal IP list stays in an enabled rule
        normal = [r for r in plan["rules"] if r["kind"] == "inbound_iplist" and r not in s
                  and "192.168.9.9" in r["evidence"]["peer_ips"]]
        self.assertEqual(normal[0]["body"]["ingress_services"], [{"proto": 6, "port": 443}, {"proto": 6, "port": 8443}])
        self.assertTrue(normal[0]["body"].get("enabled", True))


class TestPortlessProtocols(unittest.TestCase):
    def test_no_service_object_drops_and_notes(self):
        c = FakePCE()
        pb = rf.PlanBuilder(c)
        pb._cache["proto:47"] = None
        pb.add("main", "in", "allow", "inbound",
               {"description": "x", "providers": [], "consumers": [],
                "ingress_services": [{"proto": 47}, {"proto": 6, "port": 22}]}, {"services": {}})
        self.assertEqual(pb.rules[0]["body"]["ingress_services"], [{"proto": 6, "port": 22}])
        self.assertEqual(pb.rules[0]["evidence"]["dropped_services"], ["GRE"])
        pb.add("main", "in", "allow", "inbound",
               {"description": "y", "providers": [], "consumers": [], "ingress_services": [{"proto": 47}]})
        self.assertEqual(len(pb.rules), 1)  # a rule left with no services is not added


class TestNoDeny(unittest.TestCase):
    def test_apply_rejects_deny(self):
        c = FakePCE()
        plan = rf.build_plan(c, "CRM", "Prod")
        plan["rules"][0]["type"] = "deny"
        c.calls.clear()
        with self.assertRaises(rf.PCEError):
            rf.apply_plan(c, plan, log=lambda *a: None)
        self.assertFalse([1 for m, p, b in c.calls if m == "POST"])

    def test_no_riskdeny(self):
        self.assertFalse(hasattr(rf, "build_riskdeny_plan"))


class TestLocAndRoleOption(unittest.TestCase):
    def _fake(self):
        crm = wl("crm-tk01", "app_crm", "env_prod", "loc_tokyo", "role_db")
        web = wl("web-os01", "app_web", "env_prod", "loc_osaka", "role_web")
        flows = [flow(ep(web, "10.1.0.1"), ep(crm, "10.2.0.1"), 5432, n=3),
                 flow(ep(crm, "10.2.0.1"), ep(web, "10.1.0.1"), 443, n=2)]

        class F(FakePCE):
            def workloads(self, labels=None, **kw):
                return [crm]

            def traffic_query(self, src, dst, *a, **kw):
                return flows
        return F()

    def test_loc_scope_and_peer(self):
        c = self._fake()
        plan = rf.build_plan(c, "CRM", "Prod", loc="Tokyo", use_role=False)
        main = plan["rulesets"][plan["main_ruleset"]]
        self.assertEqual(main["name"], "CRM | Prod | Tokyo")
        rules = {r["kind"]: r["body"] for r in plan["rules"]}
        self.assertEqual(labels_of(rules["inbound"]["consumers"]),
                         {H["app_web"], H["env_prod"], H["loc_osaka"]})
        self.assertEqual(rules["inbound"]["providers"], [{"actors": "ams"}])
        out = [r for r in plan["rules"] if r["kind"] == "outbound"][0]
        self.assertEqual(plan["rulesets"][out["ruleset"]]["name"], "Web | Prod")
        self.assertEqual(labels_of(out["body"]["providers"]), {H["loc_osaka"]})
        self.assertEqual(labels_of(out["body"]["consumers"]),
                         {H["app_crm"], H["env_prod"], H["loc_tokyo"]})

    def test_role_off_ignores_role(self):
        c = self._fake()
        plan = rf.build_plan(c, "CRM", "Prod", use_role=False)
        for r in plan["rules"]:
            for a in r["body"]["providers"] + r["body"]["consumers"]:
                self.assertNotEqual((a.get("label") or {}).get("key"), "role")

    def test_cli_role_default_off(self):
        from illumio_rf.cli import build_parser
        a = build_parser().parse_args(["plan", "--app", "CRM"])
        self.assertFalse(a.role)
        self.assertIsNone(a.loc)



class TestServiceLimit(unittest.TestCase):
    def test_rule_with_many_services_is_split(self):
        pb = rf.PlanBuilder(FakePCE())
        svcs = [{"proto": 17, "port": 20000 + i} for i in range(95)]
        pb.add("main", "out", "allow", "outbound",
               {"description": "d", "providers": [], "consumers": [], "ingress_services": svcs},
               {"services": {}})
        self.assertEqual([len(r["body"]["ingress_services"]) for r in pb.rules], [40, 40, 15])
        self.assertEqual(sum((r["body"]["ingress_services"] for r in pb.rules), []), svcs)
        self.assertTrue(pb.rules[2]["body"]["description"].startswith("d (part 3/3)"))
        self.assertTrue(any("split into 3 rules" in n for n in pb.notes))

    def test_each_part_of_a_split_rule_has_its_own_evidence(self):
        pb = rf.PlanBuilder(FakePCE())
        pb.scan_threshold = 0
        ports = [20000 + 2 * i for i in range(45)]
        pb.add("main", "out", "allow", "outbound",
               {"description": "d", "providers": [], "consumers": [],
                "ingress_services": [{"proto": 17, "port": p} for p in ports]},
               {"services": {"{}/UDP".format(p): 1 for p in ports},
                "policy_decisions": {"allowed": 45},
                "decisions_by_service": {"{}/UDP".format(p): {"allowed": 1} for p in ports}})
        self.assertEqual([len(r["evidence"]["services"]) for r in pb.rules], [40, 5])
        self.assertEqual([r["evidence"]["policy_decisions"] for r in pb.rules], [{"allowed": 40}, {"allowed": 5}])

    def test_parts_of_a_scan_rule_stay_disabled(self):
        pb = rf.PlanBuilder(FakePCE())
        pb.scan_threshold = 100
        ports = [20000 + 2 * i for i in range(120)]
        pb.add("main", "out", "allow", "outbound",
               {"description": "d", "providers": [], "consumers": [],
                "ingress_services": [{"proto": 17, "port": p} for p in ports]},
               {"services": {"{}/UDP".format(p): 1 for p in ports}})
        self.assertEqual(len(pb.rules), 3)
        self.assertTrue(all(r["body"]["enabled"] is False for r in pb.rules))
        self.assertTrue(all(r["summary"].startswith("[disabled: possible scan, 120 ports]") for r in pb.rules))


class TestIPv6(unittest.TestCase):
    def test_matcher_picks_narrowest_ipv6_list(self):
        lists = [
            {"name": "Any (0.0.0.0/0 and ::/0)", "ip_ranges": [{"from_ip": "0.0.0.0/0"}, {"from_ip": "::/0"}]},
            {"name": "v6 site", "ip_ranges": [{"from_ip": "2001:db8::/32"}]},
            {"name": "v6 server", "ip_ranges": [{"from_ip": "2001:db8:1::/64"}]},
            {"name": "v6 range", "ip_ranges": [{"from_ip": "2001:db8:2::1", "to_ip": "2001:db8:2::ff"}]},
            {"name": "v6 except", "ip_ranges": [{"from_ip": "2001:db8:3::/48"},
                                                {"from_ip": "2001:db8:3:1::/64", "exclusion": True}]},
            {"name": "v4 only", "ip_ranges": [{"from_ip": "10.0.0.0/8"}]},
        ]
        m = rf.IPListMatcher(lists)
        self.assertEqual(m.match("2001:db8:1::10")["name"], "v6 server")
        self.assertEqual(m.match("2001:db8:2::20")["name"], "v6 range")
        self.assertEqual(m.match("2001:db8:9::1")["name"], "v6 site")
        self.assertEqual(m.match("2001:db8:3:1::5")["name"], "v6 site")  # excluded from the narrower list
        self.assertIsNone(m.match("fe80::1"))  # the catch-all list is never used
        self.assertEqual(m.match("10.1.2.3")["name"], "v4 only")
        self.assertIsNone(rf.IPListMatcher([lists[5]]).match("2001:db8::1"))


class TestPrintPlan(unittest.TestCase):
    def test_long_port_list_is_shortened_on_screen(self):
        from illumio_rf import cli
        svcs = [{"proto": 17, "port": 40000 + i} for i in range(25)]
        body = {"providers": [], "consumers": [], "ingress_services": svcs}
        r = {"summary": rf.rule_summary(body), "body": body}
        short = cli._short_summary(r)
        self.assertIn("40009/UDP and 15 more", short)
        self.assertNotIn("40010/UDP", short)
        self.assertIn("40024/UDP", r["summary"])  # the plan keeps every port

    def test_protocol_names(self):
        self.assertEqual(rf.svc_str({"proto": 2}), "IGMP")
        self.assertEqual(rf.svc_str({"proto": 132}), "protocol 132")


if __name__ == "__main__":
    unittest.main()


class TestProtocolsWithoutPorts(unittest.TestCase):
    def test_icmp_with_port_0_is_shown_as_icmp(self):
        self.assertEqual(rf.svc_str({"proto": 1, "port": 0}), "ICMP")
        self.assertEqual(rf.svc_str({"proto": 2, "port": 0}), "IGMP")
        self.assertEqual(rf.svc_str({"proto": 6, "port": 0}), "0/TCP")


class TestNeedsReviewDestinations(unittest.TestCase):
    """Destinations in no IP list are listed one by one, by FQDN when known, busiest first."""

    def plan(self):
        flows = [flow(ep(CRM2), ep(ip="203.0.113.10", fqdn="login.example.com"), 443, n=120),
                 flow(ep(CRM2), ep(ip="203.0.113.11", fqdn="login.example.com"), 443, n=80),
                 flow(ep(CRM2), ep(ip="198.51.100.20", fqdn="update.example.org"), 443, n=40),
                 flow(ep(CRM2), ep(ip="198.51.100.20", fqdn="update.example.org"), 80, n=5),
                 flow(ep(CRM2), ep(ip="192.0.2.30"), 123, proto=17, n=300)]
        flows += [flow(ep(CRM2), ep(ip="192.0.2.{}".format(40 + i)), 50000 + i * 7, proto=17, n=1)
                  for i in range(12)]
        return rf.build_plan(FakePCE(flows=flows), "CRM", "Prod", direction="out")

    def test_items(self):
        items = self.plan()["manual_review"]
        self.assertEqual([(m["peer"], m["connections"]) for m in items[:3]],
                         [("192.0.2.30", 300), ("login.example.com", 200), ("update.example.org", 45)])
        login = items[1]
        self.assertEqual(login["peer_ips"], ["203.0.113.10", "203.0.113.11"])
        self.assertEqual(login["fqdn"], "login.example.com")
        self.assertEqual(len(items), 15)

    def test_printed_list(self):
        import io
        import contextlib
        from illumio_rf import cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.print_plan(self.plan())
        text = out.getvalue()
        lines = [x.strip() for x in text.splitlines()]
        self.assertIn("[outbound] destinations not in any IP list. Add them to IP lists, then run the plan command again.", lines)
        self.assertTrue(text.index("192.0.2.30") < text.index("login.example.com") < text.index("update.example.org"))
        self.assertIn("IPs: 203.0.113.10, 203.0.113.11", lines)
        self.assertTrue(any(x.startswith("12 more destinations, each only with ports 49152+") for x in lines))
        self.assertNotIn("192.0.2.40", text)  # replies are counted, not listed


class TestSavedPlan(unittest.TestCase):
    """-o writes a JSON file for apply and a Markdown report with the same name for people."""

    def setUp(self):
        import tempfile
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "plan-crm.json")
        self.plan = rf.build_plan(FakePCE(), "CRM", "Prod", use_role=True)
        import io
        import contextlib
        from illumio_rf import cli
        self.cli = cli
        with contextlib.redirect_stdout(io.StringIO()):
            cli._save_plan(self.plan, self.path)
        with open(self.path, encoding="utf-8") as fh:
            self.saved = json.load(fh)
        with open(os.path.join(self.dir, "plan-crm.md"), encoding="utf-8") as fh:
            self.report = fh.read()

    def tearDown(self):
        import shutil
        shutil.rmtree(self.dir)

    def test_json_holds_only_what_apply_reads(self):
        self.assertNotIn("manual_review", self.saved)
        self.assertNotIn("notes", self.saved)
        self.assertEqual(self.saved["report"], "plan-crm.md")
        self.assertEqual(self.saved["direction"], "both")
        self.assertFalse([r for r in self.saved["rules"] if "evidence" in r])
        self.assertEqual([r["body"] for r in self.saved["rules"]], [r["body"] for r in self.plan["rules"]])

    def test_policy_headings(self):
        web = {"name": "Web | Prod", "href": "/orgs/1/sec_policy/draft/rule_sets/50",
               "scopes": [[{"label": {"href": H["app_web"]}}, {"label": {"href": H["env_prod"]}}]], "rules": []}
        plan = rf.build_plan(FakePCE(existing_rule_sets=[web]), "CRM", "Prod")
        heads = {rsp["name"]: self.cli.policy_heading(plan, k, rsp) for k, rsp in plan["rulesets"].items()}
        self.assertEqual(heads["CRM | Prod"], ("Policy: CRM | Prod (new)", [
            "The target app's own policy.", "Not on the PCE yet. The apply command creates it with these rules."]))
        self.assertEqual(heads["Web | Prod"], ("Policy: Web | Prod (existing)", [
            "Policy of another app, app=Web, env=Prod. Rules for traffic from the target app to that app go here.",
            "Already on the PCE. The apply command adds these rules to it.",
            "Tell the owner of that app before you run the apply command."]))

    def test_split_rules_count_decisions_per_port(self):
        r = {x["id"]: x for x in self.plan["rules"]}
        self.assertEqual(r["7"]["evidence"]["policy_decisions"], {"allowed": 2})
        self.assertEqual(sum(r["6"]["evidence"]["policy_decisions"].values()),
                         sum(r["6"]["evidence"]["services"].values()))
        self.assertIn("| allowed 2 | check: ports 49152+ |", self.report)
        # a rule that mixes decisions shows them by port
        self.assertIn("potentially_blocked 55, allowed 1520<br>443/TCP: potentially_blocked 5, allowed 1500, "
                      "8080/TCP: allowed 5", self.report)

    def test_screen_shows_a_summary_when_the_plan_is_saved(self):
        import io
        import contextlib
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.cli.print_summary(self.plan, "plan-crm.md", "plan-crm.json")
        text = out.getvalue()
        self.assertIn("Rules to add: 17", text)
        self.assertIn("Backup | Prod  new         1 rule   another app's policy. Tell its owner", text)
        self.assertIn("Needs review: no rules were made for 6 peers", text)
        self.assertIn("python -m illumio_rf apply plan-crm.json", text)
        self.assertNotIn("api.example.com", text)  # details are only in the report

    def test_apply_works_from_the_saved_json(self):
        c = FakePCE()
        res = rf.apply_plan(c, self.saved, log=lambda *a: None)
        self.assertEqual(len(res["rules"]), len(self.plan["rules"]))

    def test_report_lists_rules_and_review_in_full(self):
        for text in ("## Rules", "### Policy: CRM \\| Prod (new)", "The target app's own policy.", "## Needs review",
                     "### Destinations not in any IP list (outbound)", "| api.example.com | 203.0.113.50 |",
                     "check: was blocked", "1-120/TCP (disabled)", "## Notes"):
            self.assertIn(text, self.report)

    def test_screen_shows_the_busiest_and_points_to_the_report(self):
        import io
        import contextlib
        flows = [flow(ep(CRM2), ep(ip="198.51.100.{}".format(i)), 443, n=100 - i) for i in range(30)]
        plan = rf.build_plan(FakePCE(flows=flows), "CRM", "Prod", direction="out")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.cli.print_plan(plan, report="plan.md")
        text = out.getvalue()
        self.assertIn("198.51.100.19 ", text)
        self.assertNotIn("198.51.100.20 ", text)
        self.assertIn("10 more destinations", text)
        self.assertIn("See plan.md for all of them.", text)
        self.assertEqual(len([m for m in plan["manual_review"] if m.get("kind") == "ip"]), 30)


class TestExample(unittest.TestCase):
    def test_example_matches_the_tool(self):
        import make_example
        data, report = make_example.outputs(make_example.build())
        with open(make_example.EXAMPLE, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), data, "run python tests/make_example.py")
        with open(cli_report_path(make_example.EXAMPLE), encoding="utf-8") as fh:
            self.assertEqual(fh.read(), report, "run python tests/make_example.py")


def cli_report_path(path):
    from illumio_rf import cli
    return cli.report_path(path)


class TestMaintainerSafeguards(unittest.TestCase):
    """No changes to unrelated draft rules, explicit opt-in to apply, and reruns."""

    def _unrelated(self):
        return {"name": "Other | Prod", "href": "/orgs/1/sec_policy/draft/rule_sets/70",
                "scopes": [[{"label": {"href": "/orgs/1/labels/21"}}, {"label": {"href": H["env_prod"]}}]],
                "rules": [{"href": "/orgs/1/sec_policy/draft/rule_sets/70/sec_rules/1", "enabled": True,
                           "providers": [{"actors": "ams"}], "consumers": [{"actors": "ams"}],
                           "ingress_services": [{"port": 9999, "proto": 6}]}]}

    def test_apply_only_adds_and_leaves_existing_rules_alone(self):
        web_rs = {"name": "Web | Prod", "href": "/orgs/1/sec_policy/draft/rule_sets/50",
                  "scopes": [[{"label": {"href": H["app_web"]}}, {"label": {"href": H["env_prod"]}}]],
                  "rules": [{"href": "/orgs/1/sec_policy/draft/rule_sets/50/sec_rules/1", "enabled": True,
                             "providers": [{"actors": "ams"}], "consumers": [{"actors": "ams"}],
                             "ingress_services": [{"port": 8888, "proto": 6}]}]}
        other = self._unrelated()
        before = json.loads(json.dumps([web_rs, other]))
        c = FakePCE(existing_rule_sets=[web_rs, other])
        plan = rf.build_plan(c, "CRM", "Prod", direction="both")
        c.calls.clear()
        rf.apply_plan(c, plan, log=lambda *a: None)
        writes = [(m, p) for m, p, b in c.calls if m != "GET"]
        self.assertTrue(writes)
        self.assertFalse([w for w in writes if w[0] != "POST"], "apply sends only POST")
        planned = {v["existing_href"] for v in plan["rulesets"].values() if v["existing_href"]}
        for m, p in writes:
            if p != "/orgs/1/sec_policy/draft/rule_sets":
                self.assertTrue(p.endswith("/sec_rules"), p)
                self.assertNotIn(other["href"], p)
        self.assertIn(web_rs["href"], planned)
        self.assertEqual(other, before[1], "the unrelated policy is untouched")
        self.assertEqual(web_rs["rules"][0], before[0]["rules"][0], "the existing rule is unchanged")

    def test_rerun_after_a_stop_adds_only_the_rest(self):
        c = FakePCE()
        plan = rf.build_plan(c, "CRM", "Prod")
        orig, n = c._send, {"posts": 0}

        def failing(m, u, b=None, h=None):
            if m == "POST" and u.endswith("/sec_rules"):
                n["posts"] += 1
                if n["posts"] == 3:
                    return 500, {}, "boom"
            return orig(m, u, b, h)
        c._send = failing
        with self.assertRaises(rf.ApplyStopped):
            rf.apply_plan(c, plan, log=lambda *a: None)
        c._send = orig
        c.calls.clear()
        second = rf.apply_plan(c, plan, log=lambda *a: None)
        self.assertEqual(len(second["rules"]), len(plan["rules"]) - 2)
        self.assertEqual([x["id"] for x in second["rules"]], [r["id"] for r in plan["rules"][2:]])
        created = [b["name"] for m, p, b in c.calls if m == "POST" and p.endswith("/rule_sets")]
        self.assertNotIn("CRM | Prod", created, "the policy made by the first run is reused")
        names = [rs["name"] for rs in c.draft_rule_sets]
        self.assertEqual(len(names), len(set(names)))

    def _apply_cli(self, c, argv, answer):
        import builtins
        from illumio_rf import cli
        plan = rf.build_plan(c, "CRM", "Prod")
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "plan.json")
            with open(path, "w", encoding="utf-8") as f:
                json.dump(plan, f)
            c.calls.clear()
            real_client, real_input = cli._client, builtins.input
            asked, out = [], io.StringIO()
            cli._client = lambda args: (c, {"url": c.base})
            builtins.input = lambda prompt="": asked.append(out.getvalue()) or answer
            try:
                with contextlib.redirect_stdout(out):
                    cli.main(["apply", path] + argv)
            finally:
                cli._client, builtins.input = real_client, real_input
        return [p for m, p, b in c.calls if m != "GET"], asked

    def test_apply_writes_nothing_without_yes(self):
        for answer in ("", "no", "y", "YES please"):
            writes, asked = self._apply_cli(FakePCE(), [], answer)
            self.assertTrue(asked, "apply asks before writing")
            self.assertEqual(writes, [], answer)

    def test_apply_writes_after_yes_or_with_the_yes_option(self):
        writes, asked = self._apply_cli(FakePCE(), [], "yes")
        self.assertTrue(asked and writes)
        writes, asked = self._apply_cli(FakePCE(), ["--yes"], "")
        self.assertFalse(asked)
        self.assertTrue(writes)

    def test_apply_shows_where_it_writes_before_asking(self):
        c = FakePCE()
        writes, asked = self._apply_cli(c, [], "no")
        shown = asked[0]
        self.assertIn("Writing to : {}, org 1".format(c.base), shown)
        self.assertIn("app=CRM", shown)
        self.assertIn("CRM | Prod", shown)
        self.assertIn("[allow]", shown)

    def test_plan_and_verify_never_write_rules(self):
        c = FakePCE()
        rf.build_plan(c, "CRM", "Prod", direction="both")
        rf.verify(c, "CRM", "Prod")
        self.assertFalse([p for m, p, b in c.calls if m != "GET" and "/sec_policy/" in p])


class TestOutboundOption(unittest.TestCase):
    def parse(self, *extra):
        from illumio_rf import cli
        return cli.build_parser().parse_args(["plan", "--app", "CRM", "--env", "Prod"] + list(extra))

    def test_default_is_no_outbound_rules(self):
        self.assertEqual(self.parse().outbound, "none")
        plan = rf.build_plan(FakePCE(), "CRM", "Prod", direction="in")
        self.assertFalse([r for r in plan["rules"] if r["direction"] == "out"])
        self.assertTrue(any("plan again with --outbound observed" in n for n in plan["notes"]))

    def test_only_none_and_observed_are_accepted(self):
        self.assertEqual(self.parse("--outbound", "observed").outbound, "observed")
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            self.parse("--outbound", "all")
