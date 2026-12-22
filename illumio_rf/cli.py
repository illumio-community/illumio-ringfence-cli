"""illumio-rf command line.

  python -m illumio_rf check
  python -m illumio_rf plan --app CRM --env Prod [--days 35] -o plan.json
  python -m illumio_rf verify --app CRM --env Prod
  python -m illumio_rf apply plan.json [--yes]
"""

import argparse
import datetime
import json
import os
import re
import sys

from . import __version__
from .client import PCEClient, PCEError
from .config import load_config
from . import ringfence as rf


def _client(args):
    cfg = load_config(args.config)
    c = PCEClient(cfg["url"], cfg["org_id"], cfg["api_key"], cfg["api_secret"],
                  ca_bundle=cfg.get("ca_bundle") or None)
    for k in ("app_key", "env_key", "role_key", "loc_key"):
        if getattr(args, k, "") is None:
            setattr(args, k, cfg[k])
    return c, cfg


def _print_table(rows, cols):
    if not rows:
        print("0 rows")
        return
    widths = [max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in cols]
    print("  ".join(c.ljust(w) for c, w in zip(cols, widths)))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print("  ".join(str(r.get(c, "")).ljust(w) for c, w in zip(cols, widths)))
    print("{} rows".format(len(rows)))


# ------------------------------------------------------------- commands
def cmd_check(args):
    c, cfg = _client(args)
    labels = c.get(c.org_path + "/labels", {"max_results": 1}) or []
    print("Connected: {} org {}, read {} label".format(cfg["url"], c.org_id, len(labels)))
    detected = rf.detect_rule_schema(c)
    if detected == "new":
        print("Rule format: sources and destinations. The tool does not support this format yet, so the apply command will stop.")
    else:
        print("Rule format: {}".format("consumers and providers" if detected else
                                       "unknown, the draft has no rules"))


def _save(data, path):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)


# What apply reads. Everything else goes to the Markdown report for people.
APPLY_KEYS = ("tool", "tool_version", "kind", "generated_at", "pce", "org_id", "scope", "workload_count",
              "traffic_days", "direction", "main_ruleset", "rulesets", "rules")
APPLY_RULE_KEYS = ("id", "ruleset", "direction", "type", "kind", "summary", "body")


def report_path(path):
    base = path[:-5] if path.lower().endswith(".json") else path
    return base + ".md"


def plan_for_apply(plan, report):
    out = {k: plan[k] for k in APPLY_KEYS if k in plan}
    out["rules"] = [{k: r[k] for k in APPLY_RULE_KEYS if k in r} for r in plan["rules"]]
    out["report"] = os.path.basename(report)
    return out


def _save_plan(plan, path):
    report = report_path(path)
    _save(plan_for_apply(plan, report), path)
    with open(report, "w", encoding="utf-8") as fh:
        fh.write(render_report(plan))


def cmd_plan(args):
    c, cfg = _client(args)
    plan = rf.build_plan(
        c, args.app, args.env, days=args.days, use_traffic=not args.no_traffic,
        ruleset_name=args.ruleset_name, app_key=args.app_key, env_key=args.env_key,
        role_key=args.role_key, use_role=args.role, loc=args.loc, loc_key=args.loc_key,
        exclude_ports=set(args.exclude_port or []), min_connections=args.min_connections,
        intra_mode=args.intra, max_results=args.max_results, pce_url=cfg["url"],
        direction="both" if args.outbound == "observed" else "in",
        allow_from_traffic=not args.no_traffic_allow,
        max_port=args.max_port or None, scan_threshold=args.scan_threshold)
    if args.output:
        _save_plan(plan, args.output)
        print_summary(plan, report_path(args.output), args.output)
    else:
        print_plan(plan)
        print("\nThe plan was not saved. To add its rules to the draft later, run the plan command again with -o PLAN_FILE.")


def cmd_verify(args):
    c, _ = _client(args)
    res = rf.verify(c, args.app, args.env, days=args.days, app_key=args.app_key,
                    env_key=args.env_key, max_results=args.max_results,
                    update_rules=True, loc=args.loc, loc_key=args.loc_key)
    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return
    print("=== Ready for Full Enforcement? {} ===".format(
        ", ".join("{}={}".format(s["key"], s["value"]) for s in res["scope"])))
    print("\n[Workloads]")
    _print_table(res["workloads"], ["hostname", "enforcement", "managed", "labels"])
    if res["draft_available"]:
        print("\n[Flows with no allow rule in the draft. Full Enforcement would block them]")
        _print_table(res["would_block"], ["src", "dst", "service", "draft_decision", "connections"])
    print("\nResult:")
    if res["would_block"]:
        print("  {} flows would be blocked. Add allow rules for the ones you need.".format(
            len(res["would_block"])))
    if res["complete"] and not res["would_block"]:
        print("  The draft policy allows all {} observed flows.".format(res["flow_count"]))
        print("  Once the draft is provisioned, the workloads can move to Full Enforcement.")
    elif not res["complete"]:
        print("  Not every flow could be checked, so this does not show whether the workloads can move to "
              "Full Enforcement. See the notes below.")
    print("  Managed workloads not in Full Enforcement: {}".format(res["not_full_count"]))
    for n in res["notes"]:
        print("* " + n)


SHOW_SERVICES = 10


def _short_summary(r):
    """Shorten a long list of ports on screen. The plan JSON keeps every port."""
    svcs = (r.get("body") or {}).get("ingress_services") or []
    if len(svcs) <= SHOW_SERVICES:
        return r["summary"]
    full = ", ".join(rf.svc_str(s) for s in svcs)
    short = ", ".join(rf.svc_str(s) for s in svcs[:SHOW_SERVICES]) + " and {} more".format(len(svcs) - SHOW_SERVICES)
    return r["summary"].replace(full, short, 1)


def _ip_text(ips):
    return ", ".join(ips[:5]) + (" and {} more".format(len(ips) - 5) if len(ips) > 5 else "")


def _svc_text(svcs):
    if isinstance(svcs, dict) and len(svcs) > SHOW_SERVICES:
        return "{} ports".format(len(svcs))
    return ", ".join(svcs) if isinstance(svcs, dict) else str(svcs)


def _only_dynamic_ports(svcs):
    """True if every service is a TCP or UDP port in the dynamic range, as replies usually are."""
    ports = [k.split("/")[0] for k in svcs] if isinstance(svcs, dict) else []
    return bool(ports) and all(p.isdigit() and int(p) >= rf.DYNAMIC_PORT_MIN for p in ports)


SHOW_REVIEW = 20  # peers in no IP list shown on screen per direction; the report has all


def _print_review(items, report=None):
    """Peers without labels one by one; destinations in no IP list per direction, busiest first."""
    for m in items:
        if m.get("kind") != "ip":
            print("  - [{}] {}: {}  {} connections".format(
                m.get("direction", "inbound"), m.get("peer"),
                _svc_text(m["services"]), m.get("connections", sum(m["services"].values())
                                               if isinstance(m["services"], dict) else "?")))
            print("      -> {}".format(m["hint"]))
    for direction in ("inbound", "outbound"):
        ips = [m for m in items if m.get("kind") == "ip" and m.get("direction") == direction]
        if not ips:
            continue
        side = "sources" if direction == "inbound" else "destinations"
        print("  [{}] {} not in any IP list. Add them to IP lists, then run the plan command again.".format(direction, side))
        replies = [m for m in ips if _only_dynamic_ports(m["services"])]
        listed = [m for m in ips if m not in replies]
        shown, hidden = listed[:SHOW_REVIEW], listed[SHOW_REVIEW:]
        width = max([len(m["peer"]) for m in shown] + [10])
        for m in shown:
            print("    {}  {}  {} connections".format(m["peer"].ljust(width), _svc_text(m["services"]).ljust(18),
                                                     m["connections"]))
            if m.get("fqdn"):
                print("      {}: {}".format("IP" if len(m["peer_ips"]) == 1 else "IPs", _ip_text(m["peer_ips"])))
        if hidden:
            print("    {} more {}  {} connections".format(len(hidden), side, sum(m["connections"] for m in hidden)))
        if replies:
            print("    {} more {}, each only with ports {}+ that are usually replies  {} connections".format(
                len(replies), side, rf.DYNAMIC_PORT_MIN, sum(m["connections"] for m in replies)))
        if hidden or replies:
            print("    " + ("See {} for all of them.".format(report) if report
                           else "Save the plan with -o to get a report that lists all of them."))


def policy_heading(plan, key, rsp):
    """A short heading for a policy, and plain sentences on why its rules go there and what to do."""
    main = key == plan.get("main_ruleset", "main")
    title = "Policy: {} ({})".format(rsp["name"], "existing" if rsp.get("existing_href") else "new")
    if main:
        lines = ["The target app's own policy."]
    else:
        app = (rsp.get("scope_desc") or rsp["name"]).replace(",", ", ")
        lines = ["Policy of another app, {}. Rules for traffic from the target app to that app go here.".format(app)]
    if rsp.get("existing_href"):
        lines.append("Already on the PCE. The apply command adds these rules to it.")
    else:
        lines.append("Not on the PCE yet. The apply command creates it with these rules.")
    if not main:
        lines.append("Tell the owner of that app before you run the apply command.")
    return title, lines


def _decisions_text(dec):
    if not isinstance(dec, dict):
        return str(dec or "")
    return ", ".join("{} {}".format(k, v) for k, v in dec.items())


def _md_decisions(ev):
    """policy_decision counts. When the rule mixes decisions, also by port, so a reader sees which port."""
    dec = ev.get("policy_decisions") or {}
    by_svc = ev.get("decisions_by_service") or {}
    total = _md(_decisions_text(dec))
    if not isinstance(dec, dict) or len(dec) < 2 or not by_svc:
        return total
    parts = ["{}: {}".format(k, _decisions_text(v)) for k, v in by_svc.items() if len(by_svc) > 1]
    return total + ("<br>" + _md_list(parts, "ports") if parts else "")


def _md(text):
    return str(text).replace("|", "\\|").replace("\n", " ")


FOLD_OVER = 10  # longer lists in the report fold into a <details> element that opens on click


def _md_list(items, noun):
    """A list for a Markdown table cell. A long one folds into <details>, kept on one line so tables
    stay whole on GitHub and in VS Code; in a plain text editor the full list is still readable."""
    items = [_md(x) for x in items]
    if len(items) <= FOLD_OVER:
        return ", ".join(items)
    return "<details><summary>{} {}</summary>{}</details>".format(len(items), noun, ", ".join(items))


def _md_services(svcs):
    if isinstance(svcs, dict):
        return _md_list(["{} ({})".format(k, v) for k, v in svcs.items()], "ports")
    return _md(svcs or "")


def _md_rule_side(actors):
    out = []
    for a in actors or []:
        if "label" in a:
            out.append("{}={}".format(a["label"].get("key"), a["label"].get("value")))
        elif "ip_list" in a:
            out.append("IP list " + str(a["ip_list"].get("name") or a["ip_list"].get("href")))
        elif a.get("actors") == "ams":
            out.append("All Workloads")
        else:
            out.append(json.dumps(a, ensure_ascii=False))
    return ", ".join(out)


def render_report(plan):
    """The plan for people to read, in Markdown. apply never reads this."""
    rulesets = plan.get("rulesets") or {}
    main_key = plan.get("main_ruleset", "main")
    L = ["# Ringfencing plan", ""]
    if plan.get("scope"):
        L.append("- Scope: " + ", ".join("{}={}".format(x["key"], x["value"]) for x in plan["scope"]))
    for label, key in (("Workloads", "workload_count"), ("Traffic days", "traffic_days"),
                       ("Outbound", "direction"), ("Made", "generated_at"),
                       ("Tool", "tool_version")):
        if plan.get(key) is not None:
            value = plan[key]
            if key == "direction":
                # the option that made the plan: --outbound observed or none
                value = {"both": "observed", "in": "none"}.get(value, value)
            L.append("- {}: {}".format(label, value))
    L.append("")
    if plan.get("notes"):
        L += ["## Notes", ""] + ["- " + _md(n) for n in plan["notes"]] + [""]
    L += ["## Rules", "", "The apply command adds these rules to the draft policy.", ""]
    order = [main_key] + [k for k in rulesets if k != main_key]
    for key in order:
        rsp = rulesets.get(key)
        rules = [r for r in plan["rules"] if r.get("ruleset", "main") == key]
        if not rsp or not rules:
            continue
        title, lines = policy_heading(plan, key, rsp)
        L += ["### " + _md(title), "", " ".join(lines), ""]
        L += ["| Rule | Direction | Source | Destination | Services | Connections | Peer IPs | policy_decision | Check |",
              "|---|---|---|---|---|---|---|---|---|"]
        for r in rules:
            b = r.get("body") or {}
            ev = r.get("evidence") or {}
            svcs = _md_list([rf.svc_str(x) for x in b.get("ingress_services") or []], "services") or "All Services"
            if b.get("enabled") is False:
                svcs += " (disabled)"
            obs = ev.get("services")
            conns = sum(obs.values()) if isinstance(obs, dict) else ""
            dec = ev.get("policy_decisions") or {}
            marks = re.findall(r"\[(check: [^\]]+|scan\?)\]", r.get("summary", "") + (b.get("description") or ""))
            L.append("| {} | {} | {} | {} | {} | {} | {} | {} | {} |".format(
                r["id"], r.get("direction", ""), _md(_md_rule_side(b.get("consumers"))),
                _md(_md_rule_side(b.get("providers"))), svcs, conns,
                _md_list(ev.get("peer_ips") or [], "IP addresses"),
                _md_decisions(ev),
                _md(", ".join(dict.fromkeys(marks)))))
        L.append("")
    review = plan.get("manual_review") or []
    if review:
        L += ["## Needs review", "", "No rules were made for the traffic below, so the apply command will not allow it.", ""]
        wl = [m for m in review if m.get("kind") != "ip"]
        if wl:
            head = "### Workloads and IP addresses" if any(m.get("kind") == "address" for m in wl) else "### Workloads"
            L += [head, "", "| Direction | Peer | Services | Connections | What to do |",
                  "|---|---|---|---|---|"]
            for m in wl:
                L.append("| {} | {} | {} | {} | {} |".format(
                    m.get("direction", ""), _md(m.get("peer")), _md_services(m["services"]),
                    m.get("connections", ""), _md(m["hint"])))
            L.append("")
        for direction in ("inbound", "outbound"):
            ips = [m for m in review if m.get("kind") == "ip" and m.get("direction") == direction]
            if not ips:
                continue
            side = "Sources" if direction == "inbound" else "Destinations"
            L += ["### {} not in any IP list ({})".format(side, direction), "",
                  "Add them to IP lists, then run the plan command again. The busiest are listed first.", "",
                  "| FQDN | IP addresses | Services | Connections | Only ports {}+ |".format(rf.DYNAMIC_PORT_MIN),
                  "|---|---|---|---|---|"]
            for m in ips:
                L.append("| {} | {} | {} | {} | {} |".format(
                    _md(m.get("fqdn") or ""), _md_list(m.get("peer_ips") or [], "IP addresses"),
                    _md_services(m["services"]), m["connections"],
                    "yes" if _only_dynamic_ports(m["services"]) else ""))
            L.append("")
    return "\n".join(L)


def print_summary(plan, report, path):
    """What plan prints when it saves the plan: a short summary. The details are in the report."""
    rulesets = plan.get("rulesets") or {}
    main_key = plan.get("main_ruleset", "main")
    rules = plan["rules"]
    scope = ", ".join("{}={}".format(x["key"], x["value"]) for x in plan.get("scope") or [])
    print("=== Ringfencing plan: {} ===".format(scope))
    print("Workloads: {}   Traffic: last {} days".format(plan.get("workload_count", "-"), plan.get("traffic_days")))
    print("\nRules to add: {}".format(len(rules)))
    keys = [main_key] + [k for k in rulesets if k != main_key]
    width = max([len(rulesets[k]["name"]) for k in keys if k in rulesets] + [10])
    for k in keys:
        n = len([x for x in rules if x.get("ruleset", "main") == k])
        if k not in rulesets or (not n and k != main_key):
            continue
        rsp = rulesets[k]
        print("  {}  {:<8}  {:>3} {}{}".format(
            rsp["name"].ljust(width), "existing" if rsp.get("existing_href") else "new", n,
            "rule " if n == 1 else "rules", "" if k == main_key else "  another app's policy. Tell its owner"))
    checks = len([x for x in rules if x["summary"].startswith("[check")])
    off = len([x for x in rules if (x.get("body") or {}).get("enabled") is False])
    if checks or off:
        print("  Rules to check: {} marked [check: ...], {} disabled as possible port scans".format(checks, off))
    review = plan.get("manual_review") or []
    if review:
        wl = len([m for m in review if m.get("kind") == "workload"])
        addr = len([m for m in review if m.get("kind") == "address"])
        src = len([m for m in review if m.get("kind") == "ip" and m.get("direction") == "inbound"])
        dst = len([m for m in review if m.get("kind") == "ip" and m.get("direction") == "outbound"])
        print("\nNeeds review: no rules were made for {} peers".format(len(review)))
        if addr:
            print("  {} workloads and {} IP addresses".format(wl, addr))
        if src or dst or not addr:
            print("  {} workloads, {} sources and {} destinations not in any IP list".format(
                wl, src, dst))
    print("\nNotes: {}. They are in the report.".format(len(plan.get("notes") or [])))
    print("\nSaved the plan to {} and the report to {}".format(path, report))
    print("Read the report first. To add the rules to the draft policy, then run the apply command:")
    print("  python -m illumio_rf apply {}".format(path))


def print_plan(plan, report=None):
    rulesets = plan.get("rulesets") or {"main": plan["ruleset"]}
    main_key = plan.get("main_ruleset", "main")
    print("=== Ringfencing plan ===")
    if plan.get("scope"):
        print("Scope     : " + ", ".join("{}={}".format(s["key"], s["value"]) for s in plan["scope"]))
        print("Workloads : {}".format(plan.get("workload_count", "-")))
    others = [k for k in rulesets if k != main_key and any(r.get("ruleset", "main") == k for r in plan["rules"])]
    if others:
        print("Policies of other apps that change: " + ", ".join(rulesets[k]["name"] for k in others))
    shown_other = False
    for key, rsp in rulesets.items():
        rules = [r for r in plan["rules"] if r.get("ruleset", "main") == key]
        if key != main_key and not rules:
            continue
        if key != main_key and not shown_other:
            print("\n=== Policies of other apps ===")
            shown_other = True
        title, lines = policy_heading(plan, key, rsp)
        print("\n--- " + title)
        for line in lines:
            print("    " + line)
        for r in rules:
            dname = {"intra": "intra", "in": "in", "out": "out"}.get(r.get("direction"), "")
            print("  {:>3}. {:<5} {}".format(r["id"], dname, _short_summary(r)))
            ev = r.get("evidence") or {}
            obs = ev.get("services")
            if isinstance(obs, dict) and len(obs) > 10:
                obs = "{} ports, {} connections".format(len(obs), sum(obs.values()))
            elif isinstance(obs, dict):
                obs = ", ".join("{} {}".format(k, v) for k, v in obs.items())
            if ev.get("policy_decisions"):
                print("          connections: {}  policy_decision: {}".format(obs, _decisions_text(ev["policy_decisions"])))
            elif obs:
                print("          connections: {}".format(obs))
            if ev.get("peer_ips"):
                ips = ev["peer_ips"]
                print("          peer IPs: {}".format(_ip_text(ips)))
        if not rules:
            print("  no rules to add")
    if plan.get("manual_review"):
        print("\n=== Needs review: no rules were made for this traffic ===")
        _print_review(plan["manual_review"], report)
    print()
    for n in plan.get("notes") or []:
        print("* " + n)


def _plan_age_days(plan):
    try:
        made = datetime.datetime.strptime(plan.get("generated_at", ""), "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return None
    now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
    return (now - made).days


def cmd_apply(args):
    try:
        with open(args.plan, encoding="utf-8-sig") as fh:
            plan = json.load(fh)
    except OSError as e:
        raise SystemExit("Cannot read the plan file: {}".format(e))
    except ValueError as e:
        raise SystemExit("The plan file is not valid JSON: {}".format(e))
    if not isinstance(plan, dict) or "rules" not in plan:
        raise SystemExit("The file is not a plan made by the plan command: " + args.plan)
    rf.check_plan(plan)
    # show what will be written, made from the rule bodies, in case the file was edited by hand
    plan = dict(plan, rules=[dict(r, summary=rf.apply_summary(r)) for r in plan["rules"]])
    c, cfg = _client(args)
    if plan.get("pce") and plan["pce"].rstrip("/") != cfg["url"].rstrip("/") and not args.force:
        raise SystemExit("The plan was made on {} but you are connected to {}. Use --force to go on."
                         .format(plan["pce"], cfg["url"]))
    print("Writing to : {}, org {}".format(cfg["url"], getattr(c, "org_id", None) or plan.get("org_id", "-")))
    print_plan(plan)
    age = _plan_age_days(plan)
    if age is not None and age > 7:
        print("\n[warning] This plan was made {} days ago. The traffic and the policies may have changed "
              "since then. Consider making the plan again.".format(age))
    print("\nThe draft is shared by everyone in the organization. If someone provisions all changes before "
          "you review these rules, they go live with them. Review and provision soon after you run the apply command.")
    if not args.yes:
        ans = input("\nAdd the rules above to the draft policy? Type yes to go on: ")
        if ans.strip().lower() != "yes":
            print("Cancelled.")
            return
    ident = {"pce": cfg["url"].rstrip("/"), "org_id": getattr(c, "org_id", None) or plan.get("org_id"),
             "plan_made": plan.get("generated_at"), "scope": plan.get("scope")}
    prior = _start_result(args.result, ident) if args.result else None
    try:
        res = rf.apply_plan(c, plan)
    except rf.ApplyStopped as e:
        if args.result:
            _save_result(merge_result(prior, e.partial, ident), args.result)
            print("Saved the rules added before the stop to " + args.result, file=sys.stderr)
        raise
    if args.result:
        _save_result(merge_result(prior, res, ident), args.result)


def _save_result(res, path):
    """Save the result. If that fails after rules were added, print it so the hrefs are not lost."""
    try:
        _save(res, path)
    except OSError as e:
        print("Could not save the result to {}: {}. This is what it holds:".format(path, e), file=sys.stderr)
        print(json.dumps(res, ensure_ascii=False, indent=2), file=sys.stderr)


def _start_result(path, ident):
    """Read an earlier result file, and make sure the file can be written before anything is added.

    An earlier file is kept only if it is for the same PCE, org and plan: rule ids are numbered again
    each time a plan is made, so the records of another plan cannot be merged.
    """
    prior = None
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8-sig") as fh:
                prior = json.load(fh)
        except (OSError, ValueError) as e:
            raise SystemExit("Cannot read the result file {}: {}. Choose another --result file.".format(path, e))
        if not isinstance(prior, dict) or not isinstance(prior.get("rules"), list):
            raise SystemExit("The file {} is not a result of the apply command. Choose another --result file."
                             .format(path))
        if prior.get("plan") != ident:
            raise SystemExit("The result file {} is for another plan, PCE or org. Nothing was added. Choose "
                             "another --result file.".format(path))
    try:
        _save(merge_result(prior, {"rulesets": {}, "rules": []}, ident), path)
    except OSError as e:
        raise SystemExit("Cannot write the result file: {}".format(e))
    return prior


def merge_result(prior, res, ident=None):
    """Keep what earlier runs of the same plan added. A rule added before stays 'added'."""
    if ident is not None:
        res = dict(res, plan=ident)
    if not prior:
        return res
    out = dict(res, rulesets=dict(prior.get("rulesets") or {}, **(res.get("rulesets") or {})))
    rules = {}
    for x in (prior.get("rules") or []) + (res.get("rules") or []):
        k = (x.get("ruleset"), x.get("id"))
        old = rules.get(k)
        if old and old.get("status", "added") in ("added", "maybe added") and \
                x.get("status") == "already in the draft":
            x = dict(x, status="added")  # the earlier run added it
        rules[k] = x
    out["rules"] = list(rules.values())
    return out


# --------------------------------------------------------------- arguments
def build_parser():
    p = argparse.ArgumentParser(prog="illumio-rf",
                                description="Build Illumio ringfencing allow rules from observed traffic.")
    p.add_argument("--version", action="version", version=__version__)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("-c", "--config",
                        help="config file. Default: ./illumio.ini, then ~/.illumio-rf.ini")
    scope = argparse.ArgumentParser(add_help=False)
    scope.add_argument("--app", required=True, help="value of the target app label")
    scope.add_argument("--env", help="value of the target env label. Default: every environment of the app")
    scope.add_argument("--loc", help="value of the target loc label. Limits the target to that location "
                                     "and adds the peers' loc labels to the rules")
    # label keys are normally set in the [labels] section of illumio.ini
    scope.add_argument("--app-key", help=argparse.SUPPRESS)
    scope.add_argument("--env-key", help=argparse.SUPPRESS)
    scope.add_argument("--loc-key", help=argparse.SUPPRESS)
    scope.add_argument("--days", type=int, default=35, help="days of traffic to read. Default: 35")
    scope.add_argument("--max-results", type=int, default=100000,
                       help="maximum number of flows to read, up to 200000. Default: 100000")

    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("check", parents=[common], help="check the connection to the PCE").set_defaults(func=cmd_check)
    role = argparse.ArgumentParser(add_help=False)
    role.add_argument("--role", action="store_true",
                      help="include role labels in the rules. Default: rules per app and env")
    role.add_argument("--role-key", help=argparse.SUPPRESS)
    role.add_argument("--min-connections", type=int, default=1,
                      help="skip ports with fewer connections than this. Default: 1")

    s = sub.add_parser("plan", parents=[common, scope, role],
                       help="build a plan of allow rules from traffic")
    s.add_argument("-o", "--output",
                   help="JSON file to save the plan to. A Markdown report with the same name is saved next to it")
    s.add_argument("--ruleset-name",
                   help="policy (rule set) for the target app. Default: the draft policy named 'app | env' whose "
                        "only scope is the target, or a new one with that name")
    s.add_argument("--intra", choices=["all", "observed"], default="all",
                   help="traffic inside the app. all: All Services. observed: only observed ports. Default: all")
    s.add_argument("--no-traffic", action="store_true",
                   help="skip the traffic search and build only the rule for traffic inside the app")
    s.add_argument("--no-traffic-allow", action="store_true",
                   help="list traffic to and from other peers without turning it into rules")
    s.add_argument("--outbound", choices=["none", "observed"], default="none",
                   help="rules for traffic the target app sends. none: no rules. observed: rules for the "
                        "recorded traffic. Default: none")
    s.add_argument("--exclude-port", type=int, action="append",
                   help="destination port to skip. Can be repeated")
    s.add_argument("--max-port", type=int, default=0,
                   help="skip TCP and UDP ports above this, such as 32767. Default: 0, every port")
    s.add_argument("--scan-threshold", type=int, default=100,
                   help="a peer with at least this many ports may be a port scan; its rule is added "
                        "disabled. Default: 100. 0 turns this off")
    s.set_defaults(func=cmd_plan)

    s = sub.add_parser("verify", parents=[common, scope],
                       help="check whether the workloads can move to Full Enforcement")
    s.add_argument("--json", action="store_true", help="print the result as JSON")
    s.set_defaults(func=cmd_verify)

    s = sub.add_parser("apply", parents=[common], help="add a plan to the draft policy")
    s.add_argument("plan", help="plan JSON file made by plan")
    s.add_argument("--yes", action="store_true", help="add without asking for confirmation")
    s.add_argument("--force", action="store_true",
                   help="add even if the plan was made on a different PCE")
    s.add_argument("--result", help="save the hrefs of the added policies and rules to a JSON file")
    s.set_defaults(func=cmd_apply)
    return p


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "max_results", None) is not None and not 1 <= args.max_results <= 200000:
        parser.error("--max-results must be between 1 and 200000, the PCE limit")
    try:
        args.func(args)
    except (PCEError, ValueError) as e:
        print("Error: {}".format(e), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
