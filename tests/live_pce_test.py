"""Test every illumio-rf command and option against a real PCE, through the CLI itself.

  python tests/live_pce_test.py --app CRM --env Prod              read-only tests
  python tests/live_pce_test.py --app CRM --env Prod --write      also the apply tests
  python tests/live_pce_test.py --app CRM --env Prod --e2e-only   end-to-end test only

Pick an app that has traffic. Run it from the repository folder.

Read-only part: sends GET, traffic query POSTs and the update_rules PUT only.
Write part (--write, asks before it starts and before cleanup):
  creates labels app=RF-TEST-APP and env=RF-TEST, one unmanaged workload rf-test-wl1
  (192.0.2.21, a documentation address) and draft rule sets named "RF-TEST...",
  runs apply on them, then deletes everything it made. Nothing is provisioned.
End-to-end part (--e2e or --e2e-only, asks first): adds the app's plan to the draft, runs verify,
  then deletes the added rules. Revert the changed policies in Draft View afterwards.
Any other write is stopped before it is sent.

Results go to live-test-out/ in the current folder. They contain data from your PCE.
Credentials come from ILLUMIO_PCE, ILLUMIO_ORG_ID, ILLUMIO_API_KEY, ILLUMIO_API_SECRET.
"""
import argparse
import builtins
import collections
import contextlib
import io
import json
import os
import sys
import time
import traceback
import urllib.parse

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)

from illumio_rf import cli  # noqa: E402
from illumio_rf import client as rfc  # noqa: E402
from illumio_rf import ringfence as rf  # noqa: E402

OUT = os.path.abspath("live-test-out")
T_APP, T_ENV, T_WL = "RF-TEST-APP", "RF-TEST", "rf-test-wl1"
T_RS = "{} | {}".format(T_APP, T_ENV)
T_RS_CUSTOM = "RF-TEST custom name"

STATE = {"write": False, "sent": collections.Counter(), "created": [], "blocked": [],
         "e2e_rulesets": set(), "e2e_new_names": set(), "e2e_rules": []}


def _path(url):
    p = urllib.parse.urlsplit(url).path
    return p[len("/api/v2"):] if p.startswith("/api/v2") else p


def guarded(base):
    class Guarded(base):
        """Lets through only what this test is allowed to send."""

        def _send(self, method, url, body=None, headers=None):
            path, org = _path(url), self.org_path
            name = str((body or {}).get("name") or (body or {}).get("value") or "")
            ok = method == "GET"
            if method == "POST" and path == org + "/traffic_flows/async_queries":
                ok = True
            if method == "DELETE" and path.startswith(org + "/traffic_flows/async_queries/") \
                    and path.count("/") == 5:
                ok = True
            if method == "PUT" and path.startswith(org + "/traffic_flows/async_queries/") \
                    and path.endswith("/update_rules"):
                ok = True
            if STATE["write"]:
                owned = any(path == h or path.startswith(h + "/") for h in STATE["created"])
                if method == "POST":
                    ok = ok or (path == org + "/labels" and name.startswith("RF-TEST")) \
                        or (path == org + "/workloads" and name.startswith("rf-test-")) \
                        or (path == org + "/sec_policy/draft/rule_sets" and name.startswith("RF-TEST")) \
                        or (path == org + "/sec_policy/draft/ip_lists" and name.startswith("RF-TEST")) \
                        or (path.endswith("/sec_rules") and owned)
                elif method == "DELETE":
                    ok = ok or path in STATE["created"]
            if method == "POST" and STATE["e2e_rulesets"] is not None:
                if path == org + "/sec_policy/draft/rule_sets" and name in STATE["e2e_new_names"]:
                    ok = True
                if path.endswith("/sec_rules") and path[:-len("/sec_rules")] in STATE["e2e_rulesets"]:
                    ok = True
            if method == "DELETE" and path in STATE["e2e_rules"]:
                ok = True
            if not ok:
                STATE["blocked"].append("{} {}".format(method, path))
                raise RuntimeError("test guard: not sending {} {}".format(method, path))
            STATE["sent"][method] += 1
            st, h, text = super()._send(method, url, body, headers)
            if method == "POST" and st < 300 and path.endswith("/rule_sets") and name in STATE["e2e_new_names"]:
                STATE["e2e_rulesets"].add(json.loads(text)["href"])
                STATE["e2e_rules"].append(json.loads(text)["href"])
            elif method == "POST" and st < 300 and path.endswith("/sec_rules") \
                    and path[:-len("/sec_rules")] in STATE["e2e_rulesets"]:
                # only what this run saw the PCE create is deleted later, never an href read from a file
                STATE["e2e_rules"].insert(0, json.loads(text)["href"])
            elif method == "POST" and st < 300 and path.endswith(("/labels", "/workloads", "/rule_sets",
                                                                 "/ip_lists")):
                STATE["created"].append(json.loads(text)["href"])
            return st, h, text

        def raw(self, method, path, body=None):
            for _ in range(6):
                st, h, text = self._send(method, self._url(path), body)
                if st != 429:
                    break
                time.sleep(min(float(h.get("Retry-After") or h.get("retry-after") or 10), 60))
            if st >= 400:
                raise rfc.PCEError("{} {} -> HTTP {}: {}".format(method, path, st, text[:300]), st, text)
            return json.loads(text) if text else None
    return Guarded


# The saved plan JSON holds only what apply reads. Keep the whole plan in memory so the checks can
# also look at the notes, the evidence and the review list.
FULL_PLANS = {}
_save_plan = cli._save_plan


def _keep_full_plan(plan, path):
    FULL_PLANS[path] = plan
    return _save_plan(plan, path)


cli._save_plan = _keep_full_plan


def run_cli(argv, answer=None):
    """Run the CLI in this process. Returns rc, stdout, stderr, requests, seconds."""
    out, err = io.StringIO(), io.StringIO()
    before = collections.Counter(STATE["sent"])
    old_input = builtins.input
    builtins.input = lambda prompt="": (print(prompt, end=""), answer if answer is not None else "")[1]
    t0 = time.time()
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = cli.main(argv)
            except SystemExit as e:
                if isinstance(e.code, str):
                    print(e.code, file=sys.stderr)
                    rc = 1
                else:
                    rc = e.code or 0
            except Exception:  # noqa: BLE001
                traceback.print_exc()
                rc = "crash"
    finally:
        builtins.input = old_input
    sent = dict(STATE["sent"] - before)
    return rc, out.getvalue(), err.getvalue(), sent, round(time.time() - t0, 1)


# ------------------------------------------------------------- plan helpers
def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def ports(rule):
    for s in rule["body"].get("ingress_services") or []:
        if "port" in s:
            yield s["proto"], s["port"], s.get("to_port", s["port"])


def actor_keys(rule, label_keys):
    keys = set()
    for side in ("providers", "consumers"):
        for a in rule["body"].get(side) or []:
            if "label" in a:
                keys.add(label_keys.get(a["label"]["href"], "?"))
    return keys


def is_all_services(rule):
    return any(s.get("name") == "All Services" or (s.get("href") and "port" not in s and
               s.get("href", "").endswith("/services/1"))
               for s in rule["body"].get("ingress_services") or [])


class Runner:
    def __init__(self, args):
        self.args = args
        self.results = []
        self.label_keys = {}
        self.base = None

    def case(self, name, argv, check=None, answer=None, observe=False):
        print("\n[{}] illumio-rf {}".format(name, " ".join(argv)))
        rc, out, err, sent, secs = run_cli(argv, answer)
        problems = []
        if rc == "crash":
            problems.append("crashed with a Python traceback")
        elif check:
            try:
                problems = check(rc, out, err) or []
            except Exception as e:  # noqa: BLE001
                problems = ["check failed: {}: {}".format(type(e).__name__, e)]
        status = "observed" if observe else ("PASS" if not problems else "FAIL")
        print("  -> {}  rc={} {}s requests={}{}".format(status, rc, secs, sent,
              "".join("\n     - " + p for p in problems)))
        rec = {"name": name, "argv": argv, "status": status, "rc": rc, "seconds": secs,
               "requests": sent, "problems": problems,
               "stderr": err[-1500:], "stdout_tail": out[-2500:] if (problems or observe) else out[-600:]}
        self.results.append(rec)
        if name == "e2e-verify-before":
            rec["stdout_full"] = out
        return rec

    def plan(self, name, extra, check, observe=False):
        path = os.path.join(OUT, name + ".json")
        if os.path.exists(path):
            os.remove(path)
        FULL_PLANS.pop(path, None)
        argv = ["plan", "--app", self.args.app] + (["--env", self.args.env] if self.args.env else []) \
            + extra + ["-o", path]

        def chk(rc, out, err):
            if rc != 0:
                return ["rc={}: {}".format(rc, err.strip()[-300:])]
            p = FULL_PLANS.get(path) or load(path)
            probs = list(check(p, out) or [])
            ids = [r["id"] for r in p["rules"]]
            if ids != [str(i) for i in range(1, len(ids) + 1)]:
                probs.append("rule numbers are not 1..n: {}".format(ids[:10]))
            return probs
        rec = self.case(name, argv, chk, observe=observe)
        if os.path.exists(path):
            p = FULL_PLANS.get(path) or load(path)
            rec["plan_summary"] = {
                "rules": len(p["rules"]),
                "by_direction": dict(collections.Counter(r.get("direction") for r in p["rules"])),
                "disabled": sum(1 for r in p["rules"] if r["body"].get("enabled") is False),
                "rulesets": [v["name"] for v in p["rulesets"].values()],
                "manual_review": len(p["manual_review"]),
                "notes": p["notes"]}
            return p
        return None


# ------------------------------------------------------------- read-only part
def readonly(R, c):
    a = R.args
    scope = ["--app", a.app] + (["--env", a.env] if a.env else [])
    for lb in c.labels():
        R.label_keys[lb["href"]] = lb["key"]
    app_lb = c.find_label("app", a.app)
    env_lb = c.find_label("env", a.env) if a.env else None
    wls = c.workloads([x["href"] for x in (app_lb, env_lb) if x])
    locs = collections.Counter(lb["value"] for w in wls for lb in w.get("labels") or [] if lb.get("key") == "loc")
    has_role = any(lb.get("key") == "role" for w in wls for lb in w.get("labels") or [])
    loc = locs.most_common(1)[0][0] if locs else None
    print("Target: {} workloads, loc values {}, role labels {}".format(len(wls), dict(locs), has_role))

    # check
    R.case("check", ["check"], lambda rc, o, e: [] if rc == 0 and "Connected" in o else ["no 'Connected'"])
    R.case("check-missing-config", ["check", "-c", os.path.join(OUT, "no-such.ini")],
           lambda rc, o, e: [] if rc != 0 and "Config file not found" in e else ["expected a clear error"])

    # plan with the defaults
    def base_chk(p, out):
        probs = []
        if not p["rules"]:
            probs.append("no rules")
        elif not (p["rules"][0]["kind"] == "intra_scope" and is_all_services(p["rules"][0])):
            probs.append("rule 1 is not intra-scope All Services")
        if any("role" in actor_keys(r, R.label_keys) for r in p["rules"]):
            probs.append("role labels in rules although --role was not given")
        if any(pt == 0 for r in p["rules"] for _, pt, _ in ports(r)):
            probs.append("a rule uses port 0")
        if any("illumio-rf" not in (r["body"].get("description") or "") for r in p["rules"]):
            probs.append("a rule description does not say illumio-rf")
        if "35" not in (p["rules"][0]["body"].get("description") or ""):
            probs.append("description does not show the traffic period: "
                         + p["rules"][0]["body"].get("description", ""))
        if p.get("traffic_days") != 35:
            probs.append("traffic_days is {}".format(p.get("traffic_days")))
        return probs
    R.base = base = R.plan("plan-default", [], base_chk)
    if not base:
        print("The default plan failed, so the plan option tests are skipped.")
        return
    high = sorted({pt for r in base["rules"] for _, pt, to in ports(r) if to > 32767})
    R.results[-1]["ports_above_32767"] = high[:50]
    traffic_rules = [r for r in base["rules"] if r["kind"] != "intra_scope"]

    def role_chk(p, out):
        if has_role and not any("role" in actor_keys(r, R.label_keys) for r in p["rules"]):
            return ["no role labels in rules although the workloads have role labels"]
        return []
    R.plan("plan-role", ["--role"], role_chk)

    if loc:
        def loc_chk(p, out):
            probs = []
            if not any(s["key"] == "loc" and s["value"] == loc for s in p["scope"]):
                probs.append("loc is not in the scope")
            main = p["rulesets"][p["main_ruleset"]]
            if not main["existing_href"] and not main["name"].endswith("| " + loc):
                probs.append("main rule set name does not end with the loc: " + main["name"])
            if p["workload_count"] > len(wls):
                probs.append("more workloads with --loc than without")
            return probs
        R.plan("plan-loc", ["--loc", loc], loc_chk)
        R.plan("plan-loc-role", ["--loc", loc, "--role"], lambda p, o: [])
    else:
        R.results.append({"name": "plan-loc", "status": "skipped", "problems": ["no loc label on the workloads"]})

    R.plan("plan-outbound-none", [],
           lambda p, o: ["has out rules"] if any(r["direction"] == "out" for r in p["rules"]) else [])
    R.plan("plan-outbound-observed", ["--outbound", "observed"],
           lambda p, o: [] if any(r["direction"] == "out" for r in p["rules"]) else ["no out rules"])
    R.plan("plan-intra-observed", ["--intra", "observed"],
           lambda p, o: ["intra rule still uses All Services"]
           if any(r["kind"] == "intra_scope" and is_all_services(r) for r in p["rules"]) else [])

    def notraffic_chk(p, out):
        probs = []
        if [r["kind"] for r in p["rules"]] != ["intra_scope"]:
            probs.append("expected only the intra rule, got {}".format([r["kind"] for r in p["rules"]]))
        return probs
    rec = R.plan("plan-no-traffic", ["--no-traffic"], notraffic_chk)
    if R.results[-1].get("requests", {}).get("POST"):
        R.results[-1]["problems"].append("sent a traffic query")
        R.results[-1]["status"] = "FAIL"

    def nta_chk(p, out):
        probs = []
        if any(r["kind"] != "intra_scope" for r in p["rules"]):
            probs.append("traffic was turned into rules")
        if traffic_rules and not p["manual_review"]:
            probs.append("no peers listed for review")
        return probs
    R.plan("plan-no-traffic-allow", ["--no-traffic-allow"], nta_chk)

    single = collections.Counter(pt for r in traffic_rules for _, pt, to in ports(r) if pt == to)
    ex = [pt for pt, _ in single.most_common(2)]
    if ex:
        def ex_chk(p, out):
            return ["port {} still in {}".format(x, r["summary"]) for r in p["rules"]
                    for _, pt, to in ports(r) for x in ex if pt <= x <= to]
        R.plan("plan-exclude-port", sum((["--exclude-port", str(x)] for x in ex), []), ex_chk)

    def minc_chk(p, out):
        probs = []
        for r in p["rules"]:
            svcs = (r.get("evidence") or {}).get("services") or {}
            low = {k: v for k, v in svcs.items() if isinstance(v, int) and v < 10}
            if low:
                probs.append("rule {} has services under 10 connections: {}".format(r["id"], list(low.items())[:3]))
        if len(p["rules"]) > len(base["rules"]):
            probs.append("more rules than the default plan")
        return probs
    R.plan("plan-min-connections-10", ["--min-connections", "10"], minc_chk)

    def maxp_chk(p, out):
        probs = ["port above 32767 in rule {}: {}".format(r["id"], r["summary"])
                 for r in p["rules"] for _, pt, to in ports(r) if to > 32767]
        if high and not any("above 32767" in n for n in p["notes"]):
            probs.append("no note about skipped high ports")
        return probs
    R.plan("plan-max-port-32767", ["--max-port", "32767"], maxp_chk)

    R.plan("plan-scan-threshold-0", ["--scan-threshold", "0"],
           lambda p, o: ["disabled rules remain"] if any(r["body"].get("enabled") is False
                                                         for r in p["rules"]) else [])
    base_dis = sum(1 for r in base["rules"] if r["body"].get("enabled") is False)
    R.plan("plan-scan-threshold-3", ["--scan-threshold", "3"],
           lambda p, o: [] if sum(1 for r in p["rules"] if r["body"].get("enabled") is False) >= base_dis
           else ["fewer disabled rules than the default"])

    def rsname_chk(p, out):
        m = p["rulesets"][p["main_ruleset"]]
        return [] if m["name"] == T_RS_CUSTOM and not m["existing_href"] else ["main rule set is {}".format(m)]
    R.plan("plan-ruleset-name", ["--ruleset-name", T_RS_CUSTOM], rsname_chk)

    R.plan("plan-days-7", ["--days", "7"],
           lambda p, o: [] if p.get("traffic_days") == 7 and "7" in p["rules"][0]["body"]["description"]
           else ["traffic_days or description not 7"])
    R.plan("plan-max-results-200000", ["--max-results", "200000"], lambda p, o: [])
    R.plan("plan-max-results-300000", ["--max-results", "300000"], lambda p, o: [], observe=True)
    if a.env:
        R.case("plan-app-only", ["plan", "--app", a.app, "--no-traffic", "-o", os.path.join(OUT, "plan-app-only.json")],
               lambda rc, o, e: [] if rc == 0 and [s["key"] for s in load(os.path.join(OUT, "plan-app-only.json"))["scope"]]
               == ["app"] else ["scope is not app only"])
    R.plan("plan-hidden-app-key", ["--app-key", "app", "--env-key", "env", "--no-traffic"], lambda p, o: [])

    # label keys from illumio.ini
    ini_same = os.path.join(OUT, "labels-same.ini")
    ini_bad = os.path.join(OUT, "labels-bad.ini")
    with open(ini_same, "w", encoding="utf-8") as fh:
        fh.write("[labels]\napp = app\nenv = env\nrole = role\nloc = loc\n")
    with open(ini_bad, "w", encoding="utf-8") as fh:
        fh.write("[labels]\napp = rf-no-such-key\n")
    R.plan("plan-ini-labels-same", ["-c", ini_same, "--no-traffic"], lambda p, o: [])
    R.case("plan-ini-labels-bad", ["plan", "-c", ini_bad] + scope + ["--no-traffic"],
           lambda rc, o, e: [] if rc not in (0, "crash") and "rf-no-such-key" in e
           else ["expected an error naming the label key, got rc={} {}".format(rc, e.strip()[-200:])])

    # errors
    for nm, extra in (("plan-unknown-app", ["--app", "RF-NO-SUCH-APP"]),
                      ("plan-unknown-env", ["--app", a.app, "--env", "RF-NO-SUCH-ENV"]),
                      ("plan-unknown-loc", ["--app", a.app] + (["--env", a.env] if a.env else [])
                       + ["--loc", "RF-NO-SUCH-LOC"])):
        R.case(nm, ["plan"] + extra + ["--no-traffic"],
               lambda rc, o, e: [] if rc not in (0, "crash") and e.strip() and "Traceback" not in e
               else ["expected a short error, got rc={} {}".format(rc, e.strip()[-200:])])
    R.case("plan-intra-observed-no-traffic", ["plan"] + scope + ["--intra", "observed", "--no-traffic"],
           lambda rc, o, e: [] if rc not in (0, "crash") and "Traceback" not in e else ["expected an error"])

    # verify
    R.case("verify", ["verify"] + scope, lambda rc, o, e: [] if rc == 0 and "Result:" in o else ["no Result"])

    def vj(rc, o, e):
        d = json.loads(o)
        miss = [k for k in ("scope", "workloads", "would_block", "flow_count") if k not in d]
        return ["missing keys {}".format(miss)] if miss else []
    R.case("verify-json", ["verify", "--json"] + scope, vj)
    R.case("verify-days-7", ["verify", "--days", "7"] + scope, lambda rc, o, e: [] if rc == 0 else ["rc"])
    if loc:
        R.case("verify-loc", ["verify", "--loc", loc] + scope,
               lambda rc, o, e: [] if rc == 0 and "loc=" + loc in o else ["loc not in the scope line"])

    # what the PCE returns for draft changes, read only. The tool treats update_type delete as already gone
    kinds = collections.Counter()
    for rs in c.rule_sets("draft"):
        kinds["policy " + str(rs.get("update_type"))] += 1
        for r in (rs.get("rules") or []) + (rs.get("deny_rules") or []):
            kinds["rule " + str(r.get("update_type"))] += 1
    print("\n[draft-update-types] {}".format(dict(kinds)))
    R.results.append({"name": "draft-update-types", "argv": [], "status": "observed", "rc": 0, "seconds": 0,
                      "requests": {}, "problems": [], "stderr": "",
                      "stdout_tail": "update_type of draft policies and rules: {}. If a policy or rule was "
                                     "deleted in Draft View and not provisioned, 'delete' should appear here."
                                     .format(dict(kinds))})

    # apply without writing
    base_path = os.path.join(OUT, "plan-default.json")
    R.case("apply-answer-no", ["apply", base_path], lambda rc, o, e: [] if "Cancelled" in o else ["not cancelled"],
           answer="no")
    if R.results[-1]["requests"].get("POST"):
        R.results[-1]["status"] = "FAIL"
        R.results[-1]["problems"].append("sent a POST after answering no")
    for nm, mutate, expect in (
            ("apply-other-pce", lambda p: p.update(pce="https://other-pce.example.com:8443"), "--force"),
            ("apply-other-org", lambda p: p.update(org_id=999999), "org"),
            ("apply-deny-rule", lambda p: p["rules"][0].update(type="deny"), "Only allow rules")):
        p = load(base_path)
        mutate(p)
        path = os.path.join(OUT, nm + ".json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(p, fh)
        R.case(nm, ["apply", path, "--yes"],
               lambda rc, o, e, x=expect: [] if rc not in (0, "crash") and x in e
               else ["expected an error with '{}', got rc={} {}".format(x, rc, e.strip()[-200:])])
    R.case("apply-missing-file", ["apply", os.path.join(OUT, "no-such-plan.json"), "--yes"],
           lambda rc, o, e: [] if rc not in (0, "crash") and "Cannot read" in e else ["expected a clear error"])
    notplan = os.path.join(OUT, "not-a-plan.json")
    with open(notplan, "w", encoding="utf-8") as fh:
        fh.write("[1, 2]")
    R.case("apply-not-a-plan", ["apply", notplan, "--yes"],
           lambda rc, o, e: [] if rc not in (0, "crash") and "not a plan" in e else ["expected a clear error"])
    R.case("help", ["plan", "--help"], lambda rc, o, e: [] if "--max-port" in o and "--app-key" not in o
           else ["help text"])


# ------------------------------------------------------------- write part
def ask(msg):
    return input(msg + " Type yes to go on: ").strip().lower() == "yes"


def pending(c):
    try:
        p = c.get(c.org_path + "/sec_policy/pending")
        return {k: len(v) for k, v in (p or {}).items() if isinstance(v, list)}
    except rfc.PCEError as e:
        return "could not read: " + str(e)[:150]


def write_part(R, c, out):
    if c.find_label("app", T_APP) or c.find_label("env", T_ENV):
        raise RuntimeError("Labels {} or {} already exist. Stopping".format(T_APP, T_ENV))
    if c.find_label("app", T_APP + "-B") or any(il.get("name") == "RF-TEST IPL" for il in c.ip_lists()):
        raise RuntimeError("Label {}-B or IP list RF-TEST IPL already exists. Stopping".format(T_APP))
    if any((rs.get("name") or "").startswith("RF-TEST") for rs in c.rule_sets("draft")):
        raise RuntimeError("A rule set named like the test ones already exists. Stopping")
    out["pending_before"] = pending(c)
    print("\nDraft changes not yet provisioned:", out["pending_before"])
    print("The write test creates labels app={} and env={}, workload {} and draft rule sets "
          "'{}' and '{}'. Everything is deleted at the end.".format(T_APP, T_ENV, T_WL, T_RS, T_RS_CUSTOM))
    if not ask("Start the write test?"):
        out["write_aborted"] = True
        return
    STATE["write"] = True
    app = c.raw("POST", c.org_path + "/labels", {"key": "app", "value": T_APP})
    env = c.raw("POST", c.org_path + "/labels", {"key": "env", "value": T_ENV})
    c.raw("POST", c.org_path + "/workloads", {
        "name": T_WL, "hostname": T_WL, "interfaces": [{"name": "eth0", "address": "192.0.2.21"}],
        "labels": [{"href": app["href"]}, {"href": env["href"]}]})

    sc = ["--app", T_APP, "--env", T_ENV]
    wplan = os.path.join(OUT, "w-plan.json")
    R.case("w-plan", ["plan"] + sc + ["--no-traffic", "-o", wplan],
           lambda rc, o, e: [] if rc == 0 and len(load(wplan)["rules"]) == 1
           and not (lambda q: q["rulesets"][q["main_ruleset"]]["existing_href"])(load(wplan)) else ["expected 1 rule in a new rule set"])
    R.case("w-apply-no", ["apply", wplan], lambda rc, o, e: [] if "Cancelled" in o else ["not cancelled"],
           answer="no")
    r1 = os.path.join(OUT, "w-result1.json")
    if os.path.exists(r1):
        os.remove(r1)  # a result file left from an earlier run would be merged into this one

    def first(rc, o, e):
        if rc != 0:
            return ["rc={} {}".format(rc, e.strip()[-300:])]
        res = load(r1)
        probs = []
        if len(res["rules"]) != 1 or not res["rules"][0]["href"]:
            probs.append("--result does not list 1 rule with an href")
        rs = c.get(res["rules"][0]["ruleset_href"])
        if rs.get("name") != T_RS:
            probs.append("rule set name is {}".format(rs.get("name")))
        return probs
    R.case("w-apply-yes-result", ["apply", wplan, "--result", r1], first, answer="yes")
    R.case("w-apply-again", ["apply", wplan, "--yes"],
           lambda rc, o, e: [] if rc == 0 and "already in the draft" in o else ["the rule was added again"])
    if R.results[-1]["requests"].get("POST"):
        R.results[-1]["status"] = "FAIL"
        R.results[-1]["problems"].append("sent a POST on the second apply")
    wplan2 = os.path.join(OUT, "w-plan2.json")
    R.case("w-plan-again", ["plan"] + sc + ["--no-traffic", "-o", wplan2],
           lambda rc, o, e: [] if rc == 0 and not load(wplan2)["rules"]
           and (lambda q: q["rulesets"][q["main_ruleset"]]["existing_href"])(load(wplan2)) else ["expected 0 rules in the existing rule set"])
    p = load(wplan)
    p["pce"] = "https://other-pce.example.com:8443"
    other = os.path.join(OUT, "w-plan-other-pce.json")
    with open(other, "w", encoding="utf-8") as fh:
        json.dump(p, fh)
    R.case("w-apply-force", ["apply", other, "--yes", "--force"],
           lambda rc, o, e: [] if rc == 0 else ["rc={} {}".format(rc, e.strip()[-200:])])
    wplan3 = os.path.join(OUT, "w-plan-custom.json")
    R.case("w-plan-ruleset-name", ["plan"] + sc + ["--no-traffic", "--ruleset-name", T_RS_CUSTOM, "-o", wplan3],
           lambda rc, o, e: [] if rc == 0 else ["rc"])
    R.case("w-apply-ruleset-name", ["apply", wplan3, "--yes"],
           lambda rc, o, e: [] if rc == 0 and any(rs.get("name") == T_RS_CUSTOM for rs in c.rule_sets("draft"))
           else ["rule set {} not created".format(T_RS_CUSTOM)])
    R.case("w-verify", ["verify"] + sc,
           lambda rc, o, e: [] if rc == 0 and T_WL in o else ["test workload not listed"])
    edge_part(R, c, app, env)


def edge_part(R, c, app, env):
    """Every kind of rule, added with the apply command, then applied again."""
    lbl = lambda lb: {"label": {"href": lb["href"], "key": lb["key"], "value": lb["value"]}}  # noqa: E731
    b = c.raw("POST", c.org_path + "/labels", {"key": "app", "value": T_APP + "-B"})
    ipl = c.post(c.org_path + "/sec_policy/draft/ip_lists",
                 {"name": "RF-TEST IPL", "ip_ranges": [{"from_ip": "192.0.2.128/25"}]})
    peer = c.post(c.org_path + "/sec_policy/draft/rule_sets", {
        "name": "{}-B | {}".format(T_APP, T_ENV), "description": "illumio-rf test",
        "scopes": [[{"label": {"href": b["href"]}}, {"label": {"href": env["href"]}}]], "enabled": True})
    c.post(peer["href"] + "/sec_rules", {
        "enabled": True, "description": "made by the test before the plan",
        "providers": [{"actors": "ams"}],
        "consumers": [{"label": {"href": app["href"]}}, {"label": {"href": env["href"]}}],
        "ingress_services": [{"port": 3306, "proto": 6}], "unscoped_consumers": True,
        "resolve_labels_as": {"providers": ["workloads"], "consumers": ["workloads"]}})
    multi = c.post(c.org_path + "/sec_policy/draft/rule_sets", {
        "name": "{} | {}".format(T_APP + "-B", "RF-TEST-MULTI"), "description": "illumio-rf test",
        "scopes": [[{"label": {"href": b["href"]}}], [{"label": {"href": app["href"]}}]], "enabled": True})

    def chk_multi(rc, o, e):
        pb2 = rf.PlanBuilder(c, use_role=False)
        try:
            pb2.add_named_ruleset("m", multi["name"], [[{"label": {"href": b["href"]}}]], "", "application")
        except rf.PolicyConflict as ex:
            print("  stopped as expected:", ex)
            return []
        return ["a policy with two scopes was accepted"]
    R.case("w-policy-two-scopes", ["check"], chk_multi)

    pb = rf.PlanBuilder(c, use_role=False)
    pb.provenance = rf.provenance(35, True) + " / illumio-rf test"
    pb.scan_threshold = 100
    main = pb.app_ruleset([app, env])
    prs = pb.app_ruleset([b, env])
    me = [lbl(app), lbl(env)]
    ipa = {"ip_list": {"href": ipl["href"], "name": ipl["name"]}}

    def add(rs, d, kind, prov, cons, svcs, unscoped, ev=None):
        pb.add(rs, d, "allow", kind, {"description": "[illumio-rf] test " + kind, "providers": prov,
                                      "consumers": cons, "ingress_services": svcs,
                                      "unscoped_consumers": unscoped}, ev or {"services": {}})
    add(main, "intra", "intra_scope", [{"actors": "ams"}], [{"actors": "ams"}], [pb.all_services()], False)
    add(main, "in", "inbound", [{"actors": "ams"}], [lbl(b), lbl(env)], [{"proto": 6, "port": 443}], True)
    add(main, "in", "inbound_iplist", [{"actors": "ams"}], [ipa],
        [{"proto": 6, "port": 8443}, {"proto": 6, "port": 9000, "to_port": 9010}, {"proto": 1}], True)
    add(main, "in", "inbound_iplist", [{"actors": "ams"}], [ipa], [{"proto": 6, "port": 1000, "to_port": 1119}],
        True, {"services": {"{}/TCP".format(x): 1 for x in range(1000, 1120)}})
    add(main, "out", "outbound_iplist", [ipa], [{"actors": "ams"}], [{"proto": 17, "port": 53}], False)
    add(prs, "out", "outbound", [{"actors": "ams"}], me, [{"proto": 6, "port": 3306}], True)
    add(prs, "out", "outbound", [{"actors": "ams"}], me, [{"proto": 6, "port": 5432}], True)
    pb.finish(main)
    plan = {"tool": "illumio-rf", "kind": "ringfence", "pce": c.base, "org_id": c.org_id,
            "scope": [], "workload_count": 1, "main_ruleset": main, "rulesets": pb.rulesets,
            "rules": pb.rules, "manual_review": [], "notes": pb.notes}
    path = os.path.join(OUT, "w-edge-plan.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(plan, fh, ensure_ascii=False, indent=2)

    def plan_chk(rc, o, e):  # the plan is built in this script; check only runs to reuse the report
        probs = []
        if len(plan["rules"]) != 5:
            probs.append("expected 5 rules after leaving out the existing 3306 and intra rules, got {}".format(
                len(plan["rules"])))
        if any("3306" in r["summary"] for r in plan["rules"]):
            probs.append("the existing 3306 rule was not left out")
        if not plan["rulesets"][prs]["existing_href"]:
            probs.append("the peer app's existing rule set was not reused")
        if not any(s.get("href") and "port" not in s and s.get("name") != "All Services"
                   for r in plan["rules"] for s in r["body"]["ingress_services"]):
            probs.append("ICMP did not become a service object")
        if sum(1 for r in plan["rules"] if r["body"].get("enabled") is False) != 1:
            probs.append("expected 1 disabled rule for the scan-like peer")
        return probs
    R.case("w-edge-plan", ["check"], plan_chk)
    res = os.path.join(OUT, "w-edge-result.json")

    def first(rc, o, e):
        if rc != 0:
            return ["rc={} {}".format(rc, e.strip()[-300:])]
        r = load(res)
        probs = [] if len(r["rules"]) == 5 else ["added {} rules, expected 5".format(len(r["rules"]))]
        stored = {}
        for k, h in r["rulesets"].items():
            if h not in STATE["created"] and h != peer["href"]:
                STATE["created"].append(h)
            rs = c.get(h)
            stored[rs["name"]] = [{"enabled": x.get("enabled"), "services": x.get("ingress_services"),
                                   "providers": [list(a) for a in x.get("providers") or []],
                                   "consumers": [list(a) for a in x.get("consumers") or []]}
                                  for x in rs.get("rules") or []]
        first.stored = stored
        return probs
    if os.path.exists(res):
        os.remove(res)
    rec = R.case("w-edge-apply", ["apply", path, "--yes", "--result", res], first)
    rec["stored"] = getattr(first, "stored", None)
    R.case("w-edge-apply-again", ["apply", path, "--yes"],
           lambda rc, o, e: [] if rc == 0 and "Skipped 5 rules" in o
           else ["not all 5 rules were skipped: " + o.strip()[-300:]])
    if R.results[-1]["requests"].get("POST"):
        R.results[-1]["status"] = "FAIL"
        R.results[-1]["problems"].append("sent a POST on the second apply")


def e2e(R, c, out):
    """Real traffic -> plan -> apply into the draft -> verify -> delete what was added."""
    a = R.args
    scope = ["--app", a.app] + (["--env", a.env] if a.env else [])
    vb = os.path.join(OUT, "e2e-verify-before.json")
    rec = R.case("e2e-verify-before", ["verify", "--json"] + scope, lambda rc, o, e: [] if rc == 0 else ["rc"])
    before = json.loads(rec.pop("stdout_full")) if rec.get("stdout_full") else None
    path = os.path.join(OUT, "e2e-plan.json")
    if os.path.exists(path):
        os.remove(path)  # never apply a plan left from an earlier run
    rec = R.case("e2e-plan", ["plan"] + scope + ["--outbound", "observed", "-o", path],
                 lambda rc, o, e: [] if rc == 0 else ["rc"])
    if rec["status"] != "PASS" or not os.path.exists(path):
        print("The plan failed, so the end-to-end test stops here.")
        out["e2e_aborted"] = True
        return
    plan = FULL_PLANS.get(path) or load(path)
    for k, rs in plan["rulesets"].items():
        if rs["existing_href"]:
            STATE["e2e_rulesets"].add(rs["existing_href"])
        else:
            STATE["e2e_new_names"].add(rs["name"])
    out["e2e_before_pending"] = pending(c)
    print("\nThe end-to-end test adds {} rules to these draft rule sets: {}".format(
        len(plan["rules"]), ", ".join(rs["name"] for rs in plan["rulesets"].values())))
    print("Afterwards it deletes the added rules. Existing rule sets stay marked as changed in the draft "
          "until you Revert them in Draft View. Nothing is provisioned.")
    if not ask("Start the end-to-end test?"):
        out["e2e_aborted"] = True
        return
    res_path = os.path.join(OUT, "e2e-result.json")
    if os.path.exists(res_path):
        os.remove(res_path)  # never read a result left from an earlier run
    try:
        R.case("e2e-apply", ["apply", path, "--yes", "--result", res_path],
               lambda rc, o, e: [] if rc == 0 else ["rc={} {}".format(rc, e.strip()[-300:])])
        if os.path.exists(res_path):
            out["e2e_added"] = len([x for x in load(res_path)["rules"] if x.get("status") == "added"])

        # what may still be blocked: port 0, and peers whose rules were added disabled
        disabled = [r for r in plan["rules"] if r["body"].get("enabled") is False]
        review = set()
        for m in plan.get("manual_review") or []:
            review.update(m.get("peer_ips") or [])
            if str(m.get("peer", "")).startswith("workload "):
                review.add(m["peer"][len("workload "):])

        def expected(row):
            svc = row["service"]
            if svc.startswith("0/"):
                return "port 0"
            if row["src"] in review or row["dst"] in review:
                return "needs review"
            for r in disabled:
                ev = r.get("evidence") or {}
                ips = set(ev.get("peer_ips") or [])
                if svc in (ev.get("services") or {}) and (not ips or row["src"] in ips or row["dst"] in ips):
                    return "disabled rule " + r["id"]
            return None

        def after_chk(rc, o, e):
            d = json.loads(o)
            left = d["would_block"]
            unexpected = [x for x in left if not expected(x)]
            reasons = collections.Counter(expected(x) or "unexpected" for x in left)
            out["e2e_verify"] = {"flows": d["flow_count"], "would_block": len(left),
                                 "before": len(before["would_block"]) if before else None,
                                 "reasons": dict(reasons), "unexpected": unexpected[:60]}
            print("  would_block before {} after {} ({})".format(
                out["e2e_verify"]["before"], len(left), dict(reasons)))
            probs = ["{} flows still blocked that the plan should allow, e.g. {}".format(
                len(unexpected), unexpected[:3])] if unexpected else []
            # an empty would_block proves nothing unless every flow was checked
            out["e2e_verify"].update(complete=d.get("complete"), undecided=d.get("undecided_count"),
                                     truncated=d.get("truncated"))
            if not d["flow_count"]:
                probs.append("verify read no flows, so nothing was checked")
            if d.get("undecided_count"):
                probs.append("{} flows have no draft policy decision".format(d["undecided_count"]))
            if d.get("truncated"):
                probs.append("the traffic search hit the limit, so not every flow was checked")
            if d.get("complete") is not True and not (d.get("undecided_count") or d.get("truncated")):
                probs.append("verify did not report that every flow was checked")
            return probs
        R.case("e2e-verify-after", ["verify", "--json"] + scope, after_chk)
    finally:
        e2e_cleanup(c, out)


def e2e_cleanup(c, out):
    if not STATE["e2e_rules"]:
        return
    rules = [h for h in STATE["e2e_rules"] if "/sec_rules/" in h]
    sets = [h for h in STATE["e2e_rules"] if "/sec_rules/" not in h]
    print("\nDeleting the {} rules and {} new rule sets the end-to-end test added.".format(len(rules), len(sets)))
    if not ask("Delete them?"):
        out["e2e_left_behind"] = STATE["e2e_rules"]
        return
    res = {}
    for h in rules + sets:
        try:
            c.raw("DELETE", h)
            res[h] = "deleted"
        except Exception as e:  # noqa: BLE001
            res[h] = "failed: " + str(e)[:200]
    out["e2e_cleanup"] = {"deleted": sum(v == "deleted" for v in res.values()),
                          "failed": {h: v for h, v in res.items() if v != "deleted"}}
    out["e2e_after_pending"] = pending(c)
    print("Deleted {} of {}. Draft changes not yet provisioned: {}".format(
        out["e2e_cleanup"]["deleted"], len(res), out["e2e_after_pending"]))
    if any(rs["existing_href"] for rs in load(os.path.join(OUT, "e2e-plan.json"))["rulesets"].values()):
        print("Revert these rule sets in Draft View: " + ", ".join(
            rs["name"] for rs in load(os.path.join(OUT, "e2e-plan.json"))["rulesets"].values()
            if rs["existing_href"]))


def async_part(R, c):
    """Read-only: read each list the tool uses as an async job and compare it with a normal GET."""
    org = c.org_path
    for name, path in (("labels", org + "/labels"), ("workloads", org + "/workloads"),
                       ("policies", org + "/sec_policy/draft/rule_sets"),
                       ("ip-lists", org + "/sec_policy/draft/ip_lists"),
                       ("services", org + "/sec_policy/draft/services")):
        def chk(rc, o, e, path=path):
            sync = c.get(path, {"max_results": 10000}) or []
            full = c._get_collection_async(path, {"max_results": 10000})
            if full is None:
                return ["the async job did not return the list"]
            a, b = {x.get("href") for x in sync}, {x.get("href") for x in full}
            if len(sync) < c.SYNC_LIMIT and a != b:
                return ["async returned {} objects, normal GET {}".format(len(b), len(a))]
            print("  normal GET {} objects, async job {} objects".format(len(a), len(b)))
            return []
        R.case("async-" + name, ["check"], chk)


@contextlib.contextmanager
def env_vars(**kv):
    """Set environment variables for a block, then put the old values back. None removes one."""
    old = {k: os.environ.get(k) for k in kv}
    try:
        for k, v in kv.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        yield
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def _start_connect_proxy():
    """A small local HTTPS proxy on 127.0.0.1 that only passes CONNECT tunnels and records the hosts."""
    import socket
    import threading
    seen, errors = [], []
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)

    def pipe(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.close()
                except OSError:
                    pass

    def handle(cl):
        try:
            head = b""
            while b"\r\n\r\n" not in head:
                d = cl.recv(4096)
                if not d:
                    return cl.close()
                head += d
            line = head.split(b"\r\n", 1)[0].decode("latin-1").split()
            if len(line) < 2 or line[0] != "CONNECT":
                cl.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
                return cl.close()
            host, port = line[1].rsplit(":", 1)
            seen.append(line[1])
            up = socket.create_connection((host, int(port)), timeout=30)
            cl.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            threading.Thread(target=pipe, args=(cl, up), daemon=True).start()
            threading.Thread(target=pipe, args=(up, cl), daemon=True).start()
        except OSError as e:
            errors.append("{}: {}".format(type(e).__name__, e))
            cl.close()

    def serve():
        while True:
            try:
                cl, _ = srv.accept()
            except OSError:
                break
            threading.Thread(target=handle, args=(cl,), daemon=True).start()
    threading.Thread(target=serve, daemon=True).start()
    return srv, seen, errors


def _unrelated_ca(host, port):
    """A PEM bundle that must not verify the PCE: a system CA that is not in the PCE's chain.

    The PCE's own certificate does not work for this on Python 3.13 and later, which trusts a
    certificate in the bundle even when it is not a CA (VERIFY_X509_PARTIAL_CHAIN).
    """
    import socket
    import ssl
    ctx = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=30) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            chain = tls.get_verified_chain() if hasattr(tls, "get_verified_chain") else None
    if chain is None:
        return ssl.get_server_certificate((host, port))  # older Python: a leaf is not a CA
    chain = [c if isinstance(c, bytes) else c.public_bytes() for c in chain]
    infos, ders = ctx.get_ca_certs(), ctx.get_ca_certs(binary_form=True)
    # the verified chain ends at a system CA: leave out every CA with that subject
    anchors = {str(info.get("subject")) for info, der in zip(infos, ders) if der in chain}
    for info, der in zip(infos, ders):
        if der not in chain and str(info.get("subject")) not in anchors:
            return ssl.DER_cert_to_PEM_cert(der)
    raise RuntimeError("no system CA outside the PCE's chain")


def connection_part(R):
    """Read-only: the check command through a proxy, with ca_bundle, and with a wrong ca_bundle."""
    import ssl
    url = urllib.parse.urlparse(__import__("illumio_rf.config", fromlist=["x"]).load_config(None)["url"])
    host, port = url.hostname, url.port or 443

    srv, seen, errors = _start_connect_proxy()
    proxy = "http://127.0.0.1:{}".format(srv.getsockname()[1])

    def chk_proxy(rc, o, e):
        probs = [] if rc == 0 and "Connected" in o else ["no 'Connected': " + e.strip()[-300:]]
        if not any(s.startswith(host) for s in seen):
            probs.append("the proxy saw no connection to {}: {}".format(host, seen))
        if errors:
            probs.append("the test proxy failed: {}".format(errors[:3]))
        return probs
    with env_vars(HTTPS_PROXY=proxy, https_proxy=proxy, NO_PROXY=None, no_proxy=None):
        R.case("conn-proxy", ["check"], chk_proxy)
    srv.close()

    paths = ssl.get_default_verify_paths()
    bundle = os.path.join(OUT, "ca-bundle-system.pem")
    if paths.cafile and os.path.exists(paths.cafile):
        bundle = paths.cafile
    else:
        ders = ssl.create_default_context().get_ca_certs(binary_form=True)
        with open(bundle, "w") as f:
            f.write("".join(ssl.DER_cert_to_PEM_cert(d) for d in ders))
    with env_vars(ILLUMIO_CA_BUNDLE=bundle):
        R.case("conn-ca-bundle", ["check"],
               lambda rc, o, e: [] if rc == 0 and "Connected" in o else ["no 'Connected': " + e.strip()[-300:]])

    wrong = os.path.join(OUT, "ca-bundle-wrong.pem")
    with open(wrong, "w") as f:
        f.write(_unrelated_ca(host, port))

    def chk_wrong(rc, o, e):
        probs = []
        if rc == 0:
            probs.append("check passed with a CA bundle that should not verify the PCE")
        if "ILLUMIO_CA_BUNDLE" not in e + o:
            probs.append("the error does not point to ILLUMIO_CA_BUNDLE: " + (e + o).strip()[-300:])
        return probs
    with env_vars(ILLUMIO_CA_BUNDLE=wrong):
        rec = R.case("conn-ca-bundle-wrong", ["check"], chk_wrong)
    if rec["seconds"] > 10 and rec["status"] == "PASS":
        rec["status"], rec["problems"] = "FAIL", ["took {}s: the error was retried".format(rec["seconds"])]


BULK = 510
LARGE = 300


def large_part(R, c, out):
    """Apply a plan of many rules to a test policy, apply it again, then delete it in cleanup."""
    name = T_APP + "-LARGE"
    if c.find_label("app", name) or rf._find_ruleset(c, name):
        raise RuntimeError("A label or policy named {} already exists. Stopping".format(name))
    print("\nThe large test creates label app={} and policy '{}', adds {} rules to it with apply, "
          "runs apply again, then deletes everything. Nothing is provisioned.".format(name, name, LARGE))
    if not ask("Start the large test?"):
        out["large_aborted"] = True
        return
    STATE["write"] = True
    lb = c.raw("POST", c.org_path + "/labels", {"key": "app", "value": name})
    rules = []
    for i in range(LARGE):
        body = {"description": "[illumio-rf] large test", "providers": [{"actors": "ams"}],
                "consumers": [{"actors": "ams"}], "ingress_services": [{"proto": 6, "port": 20000 + i}],
                "unscoped_consumers": False}
        rules.append({"id": str(i + 1), "ruleset": "main", "direction": "intra", "type": "allow",
                      "kind": "intra_scope", "summary": rf.rule_summary(body), "evidence": {}, "body": body})
    plan = {"tool": "illumio-rf", "kind": "ringfence", "generated_at": rf._now_iso(), "pce": "",
            "org_id": c.org_id, "workload_count": 0,
            "scope": [{"key": "app", "value": name, "href": lb["href"]}],
            "main_ruleset": "main", "manual_review": [], "notes": [], "rules": rules,
            "rulesets": {"main": {"name": name, "description": "illumio-rf test", "existing_href": None,
                                  "scopes": [[{"label": {"href": lb["href"]}}]], "role": "application"}}}
    path, res_path = os.path.join(OUT, "large-plan.json"), os.path.join(OUT, "large-result.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(plan, fh)

    def chk(rc, o, e):
        added = len(load(res_path)["rules"]) if os.path.exists(res_path) else 0
        out["large"] = {"added": added}
        return [] if rc == 0 and added == LARGE else ["rc={} added {} of {}".format(rc, added, LARGE)]
    rec = R.case("large-apply", ["apply", path, "--yes", "--result", res_path], chk)
    out.setdefault("large", {})["seconds"] = rec.get("seconds")
    R.case("large-apply-again", ["apply", path, "--yes"],
           lambda rc, o, e: [] if rc == 0 and "Skipped {} rules".format(LARGE) in o
           else ["not all {} rules were skipped".format(LARGE)])


def bulk_part(R, c, out):
    """Create more than 500 labels and check that the tool reads all of them."""
    before = c.get(c.org_path + "/labels", {"key": "app", "max_results": 10000}) or []
    if any(str(lb.get("value", "")).startswith("RF-TEST-BULK") for lb in before):
        raise RuntimeError("Labels named RF-TEST-BULK already exist. Stopping")
    print("\nThe bulk test creates {} labels app=RF-TEST-BULK-0001 and up, reads the app labels, "
          "then deletes them. Labels are not part of the draft and show in the PCE right away. "
          "Creating and deleting takes about 3 minutes.".format(BULK))
    if not ask("Start the bulk test?"):
        out["bulk_aborted"] = True
        return
    STATE["write"] = True
    for i in range(1, BULK + 1):
        c.raw("POST", c.org_path + "/labels", {"key": "app", "value": "RF-TEST-BULK-{:04d}".format(i)})
        time.sleep(0 if "--fake" in sys.argv else 0.12)
        if i % 100 == 0:
            print("  created", i)
    expected = len(before) + BULK

    def chk(rc, o, e):
        raw_sync = c.get(c.org_path + "/labels", {"key": "app", "max_results": 10000}) or []
        got = c.labels(key="app")
        out["bulk"] = {"expected": expected, "normal_get": len(raw_sync), "tool": len(got)}
        print("  expected {}, normal GET returned {}, the tool read {}".format(expected, len(raw_sync), len(got)))
        return [] if len(got) == expected else ["the tool read {} labels, expected {}".format(len(got), expected)]
    R.case("bulk-labels", ["check"], chk)


def cleanup(c, out):
    if not STATE["created"]:
        return
    print("\nDeleting the {} objects the test made: rule sets, then the workload, then labels.".format(
        len(STATE["created"])))
    if not ask("Delete them?"):
        out["left_behind"] = list(STATE["created"])
        return
    order = lambda h: (0 if "/rule_sets/" in h else 1 if "/ip_lists/" in h  # noqa: E731
                       else 2 if "/workloads/" in h else 3)
    res = {}
    for h in sorted(reversed(STATE["created"]), key=order):
        if len(STATE["created"]) > 100:
            time.sleep(0 if "--fake" in sys.argv else 0.12)
        try:
            c.raw("DELETE", h)
            res[h] = "deleted"
        except Exception as e:  # noqa: BLE001
            res[h] = "failed: " + str(e)[:200]
    out["cleanup"] = res
    out["pending_after"] = pending(c)
    print("Deleted {} of {}. Draft changes not yet provisioned: {}".format(
        sum(v == "deleted" for v in res.values()), len(res), out["pending_after"]))


def tool_queries(c):
    """Number of traffic queries on the PCE whose name starts with illumio-rf."""
    try:
        qs = c.get(c.org_path + "/traffic_flows/async_queries") or []
    except Exception:  # noqa: BLE001
        return None
    return sum(1 for q in qs if str((q.get("query_parameters") or {}).get("query_name", "")).startswith("illumio-rf"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", required=True)
    ap.add_argument("--env")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--e2e", action="store_true")
    ap.add_argument("--bulk", action="store_true")
    ap.add_argument("--large", action="store_true")
    ap.add_argument("--e2e-only", action="store_true")
    ap.add_argument("--fake", action="store_true", help=argparse.SUPPRESS)
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    if a.fake:
        sys.path.insert(0, os.path.join(REPO, "tests"))
        import test_illumio_rf as T
        class FakeW(T.FakePCE):
            def _send(self, method, url, body=None, headers=None):
                path = _path(url)
                if method == "POST" and path in ("/orgs/1/labels", "/orgs/1/workloads"):
                    self.next_id += 1
                    obj = dict(body, href="{}/{}".format(path, self.next_id))
                    if path.endswith("labels"):
                        T.L["x{}".format(self.next_id)] = obj
                    else:
                        T.CRM1.setdefault("_extra", None)
                        self.extra_wl = dict(obj, labels=[l for l in T.L.values()
                                                          if {"href": l["href"]} in body["labels"]])
                    return 201, {}, json.dumps(obj)
                if method == "GET" and path == "/orgs/1/workloads" and getattr(self, "extra_wl", None) \
                        and "RF" in urllib.parse.unquote(url):
                    return 200, {}, json.dumps([self.extra_wl])
                if method == "POST" and path == "/orgs/1/sec_policy/draft/ip_lists":
                    self.next_id += 1
                    return 201, {}, json.dumps(dict(body, href="{}/{}".format(path, self.next_id)))
                if method == "DELETE":
                    self.draft_rule_sets = [r for r in self.draft_rule_sets if r["href"] != path]
                    return 204, {}, ""
                if method == "GET" and path == "/orgs/1/sec_policy/pending":
                    return 200, {}, json.dumps({"rule_sets": []})
                return super()._send(method, url, body, headers)
        G = guarded(FakeW)
        shared = G()
        cli.PCEClient = lambda *x, **k: shared
        c = shared
    else:
        for v in ("ILLUMIO_PCE", "ILLUMIO_API_KEY", "ILLUMIO_API_SECRET"):
            if not os.environ.get(v) and not (v == "ILLUMIO_PCE" and os.environ.get("ILLUMIO_PCE_URL")):
                sys.exit("Set the environment variable " + v)
        G = guarded(rfc.PCEClient)
        cli.PCEClient = G
        cfg = __import__("illumio_rf.config", fromlist=["x"]).load_config(None)
        c = G(cfg["url"], cfg["org_id"], cfg["api_key"], cfg["api_secret"],
              ca_bundle=cfg.get("ca_bundle") or None)
    R = Runner(a)
    q_before = tool_queries(c)
    import platform
    out = {"tool_version": __import__("illumio_rf").__version__, "target": {"app": a.app, "env": a.env},
           "python": platform.python_version(), "platform": platform.platform()}
    try:
        if not a.e2e_only:
            readonly(R, c)
            async_part(R, c)
            if not a.fake:
                connection_part(R)
            if a.bulk:
                bulk_part(R, c, out)
            if a.large:
                large_part(R, c, out)
            if a.write:
                write_part(R, c, out)
        if a.e2e or a.e2e_only:
            e2e(R, c, out)
    except Exception as e:  # noqa: BLE001
        out["error"] = "{}: {}".format(type(e).__name__, str(e)[:800])
        out["trace"] = traceback.format_exc()[-2000:]
        print("\nError:", out["error"])
    finally:
        try:
            if a.write or a.bulk or a.large:
                cleanup(c, out)
        finally:
            STATE["write"] = False
            q_after = tool_queries(c)
            if q_before is not None and q_after is not None:
                left = q_after - q_before
                R.results.append({"name": "traffic-queries-deleted", "status": "PASS" if left <= 0 else "FAIL",
                                  "problems": [] if left <= 0 else
                                  ["{} traffic queries made by the tool are still on the PCE".format(left)]})
            out["results"] = R.results
            out["summary"] = dict(collections.Counter(r["status"] for r in R.results))
            out["requests_sent"] = dict(STATE["sent"])
            out["blocked_by_guard"] = STATE["blocked"]
            path = os.path.join(OUT, "result.json")
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(out, fh, ensure_ascii=False, indent=2, default=str)
            print("\nSummary:", out["summary"])
            for r in R.results:
                if r["status"] == "FAIL":
                    print("  FAIL", r["name"], r["problems"][:2])
            print("Requests sent:", dict(STATE["sent"]), " blocked:", len(STATE["blocked"]))
            print("Result file:", path)


if __name__ == "__main__":
    main()
