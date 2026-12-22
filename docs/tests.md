# Tests

[日本語](tests.ja.md)

illumio-rf has two kinds of tests: unit tests, which do not connect to a PCE, and a test that tries every command on a real PCE. This document describes how to run each and what each checks.

## Contents

- [Unit tests](#unit-tests)
  - [Running the unit tests](#running-the-unit-tests)
  - [The fake PCE](#the-fake-pce)
  - [The plan built from the made-up data](#the-plan-built-from-the-made-up-data)
  - [What the other unit tests check](#what-the-other-unit-tests-check)
- [Test on a real PCE](#test-on-a-real-pce)
  - [Running the test on a real PCE](#running-the-test-on-a-real-pce)
  - [Required permissions](#required-permissions)
  - [What is checked](#what-is-checked)
  - [What is created and deleted on the PCE](#what-is-created-and-deleted-on-the-pce)
  - [Reading the results](#reading-the-results)

## Unit tests

The unit tests run illumio-rf against a fake PCE. This section describes the made-up data they use and the plan built from it. By comparing this section with the test results, you can check how illumio-rf behaves without a PCE.

### Running the unit tests

In the illumio-rf folder, run:

```
python -m unittest discover -s tests -v
```

When all tests pass, the last line shows `OK`.

The plan that `plan --app CRM --env Prod --outbound observed` builds from this made-up data is in plan-crm-prod.md and plan-crm-prod.json in the examples folder. `python tests/make_example.py` makes them again. If a change to the tool changes the plan, a unit test fails; make them again then.

### The fake PCE

The `FakePCE` class in `tests/test_illumio_rf.py` answers in the same shape as the PCE API, using the made-up data below. It records every request illumio-rf sends, and the tests use that record to check what illumio-rf tried to write.

#### Workloads

The target app is app=CRM, env=Prod.

| Workload | IP address | Labels | Notes |
|---|---|---|---|
| crm-db01 | 10.0.0.1 | app=CRM, env=Prod, role=DB | Target app |
| crm-ap01 | 10.0.0.2 | app=CRM, env=Prod, role=AP | Target app |
| web01 | 10.0.1.1 | app=Web, env=Prod, role=Web | |
| crm-dev01 | 10.0.2.1 | app=CRM, env=Dev | Same app, another environment |
| legacy01 | 10.0.3.3 | No labels | |
| mon01 | 10.0.5.1 | app=Monitor, env=Prod, role=Mon, OS=Linux | Has the custom label type OS |
| bkp01 | 10.0.6.1 | app=Backup, env=Prod | Unmanaged, no hostname, no role |
| jump01 | 10.0.7.1 | env=Prod, role=Jump | No app label |

#### IP lists

| IP list | Address ranges |
|---|---|
| Any (0.0.0.0/0 and ::/0) | 0.0.0.0/0 and ::/0 |
| External | 8.8.8.0/24 |
| Internal | 192.168.0.0/16, except 192.168.100.0/24 |
| Datacenter | 10.200.0.0/16 |
| Partner-v6 | 2001:db8:10::/48 |

#### Traffic

| No. | Source | Destination | Port | Connections | Notes |
|---|---|---|---|---|---|
| 1 | crm-ap01 | crm-db01 | 5432/TCP | 10 | |
| 2 | web01 | crm-ap01 | 8443/TCP | 50 | |
| 3 | web01 | crm-ap01 | 443/TCP | 5 | |
| 4 | crm-dev01 | crm-ap01 | 22/TCP | 1 | |
| 5 | 192.168.9.9 | crm-ap01 | 8443/TCP | 3 | |
| 6 | legacy01 | crm-db01 | ICMP | 2 | |
| 7 | crm-db01 | web01 | 443/TCP | 7 | |
| 8 | crm-ap01 | 8.8.8.8 | 53/UDP | 4 | |
| 9 | web01 | crm-db01 | 445/TCP | 6 | |
| 10 | crm-ap01 | crm-db01 | 3389/TCP | 2 | |
| 11 | 10.9.9.9 | crm-db01 | 3389/TCP | 1 | |
| 12 | crm-ap01 | crm-db01 | 5432/TCP | 1000 | With process and user names |
| 13 | crm-db01 | crm-ap01 | ICMP | 10 | |
| 14, 15 | web01 | crm-ap01 | 443/TCP | 1200, 300 | One service in two records |
| 16 | web01 | crm-ap01 | 8080 to 8083/TCP | 5 each | Consecutive ports in four records |
| 17 | web01 | crm-ap01 | 51515/TCP | 2 | A reply port |
| 18 | web01 | crm-db01 | 0/TCP | 3 | Port 0 |
| 19 | mon01 | crm-db01 | 161/UDP | 500 | |
| 20 | mon01 | crm-ap01 | 161/UDP | 500 | |
| 21 | mon01 | crm-db01 | ICMP | 50 | |
| 22 | mon01 | crm-ap01 | 9100/TCP | 80 | |
| 23 | mon01 | crm-ap01 | IGMP | 4 | |
| 24 | bkp01 | crm-db01 | 5432/TCP | 20 | Blocked by the PCE |
| 25 | jump01 | crm-ap01 | 22/TCP | 4 | |
| 26, 27 | 192.168.10.5, 192.168.10.6 | crm-ap01 | 443/TCP | 7, 9 | Two addresses in one IP list |
| 28 | 192.168.100.7 | crm-ap01 | 443/TCP | 1 | In an excluded range of an IP list |
| 29 | 2001:db8:10::5 | crm-ap01 | 443/TCP | 6 | IPv6 |
| 30 | 10.200.0.9 | crm-db01 | 1 to 120/TCP | 1 each | 120 ports, an example of a port scan |
| 31 | 10.200.0.10 | crm-db01 | 443/TCP | 3 | policy_decision is unknown |
| 32 | crm-ap01 | web01 | 443/TCP | 40 | |
| 33 | crm-db01 | bkp01 | 873/TCP | 12 | To an unmanaged workload |
| 34, 35 | crm-ap01 | 8.8.8.8 | 53/UDP, 53/TCP | 30, 2 | Destination has the FQDN dns.example.net |
| 36 | crm-ap01 | 203.0.113.50 | 443/TCP | 5 | Destination has the FQDN api.example.com |
| 37 | crm-ap01 | 2001:db8:10::80 | 443/TCP | 3 | IPv6 |
| 38 | crm-db01 | legacy01 | 514/UDP | 8 | |

### The plan built from the made-up data

This is the plan from `plan --app CRM --env Prod --role --outbound observed`. The test `test_plan_role_granular` checks that this is the plan.

#### Rules

| Rule | Policy | Source | Destination | Services | Traffic used |
|---|---|---|---|---|---|
| 1 | CRM \| Prod | All Workloads | All Workloads | All Services | 1, 10, 12, 13 |
| 2 | CRM \| Prod | app=Backup, env=Prod | role=DB | 5432/TCP, marked `[check: no role label]` and `[check: was blocked]` | 24 |
| 3 | CRM \| Prod | app=CRM, env=Dev | role=AP | 22/TCP, marked `[check: no role label]` | 4 |
| 4 | CRM \| Prod | app=Monitor, env=Prod, role=Mon | role=AP | 9100/TCP, 161/UDP | 20, 22 |
| 5 | CRM \| Prod | app=Monitor, env=Prod, role=Mon | role=DB | S-ICMP, 161/UDP | 19, 21 |
| 6 | CRM \| Prod | app=Web, env=Prod, role=Web | role=AP | 443/TCP, 8080-8083/TCP, 8443/TCP | 2, 3, 14 to 16 |
| 7 | CRM \| Prod | app=Web, env=Prod, role=Web | role=AP | 51515/TCP, marked `[check: ports 49152+]` | 17 |
| 8 | CRM \| Prod | app=Web, env=Prod, role=Web | role=DB | 445/TCP | 9 |
| 9 | CRM \| Prod | IP list Datacenter | role=DB | 1-120/TCP, disabled | 30 |
| 10 | CRM \| Prod | IP list Datacenter | role=DB | 443/TCP | 31 |
| 11 | CRM \| Prod | IP list Internal | role=AP | 443/TCP, 8443/TCP | 5, 26, 27 |
| 12 | CRM \| Prod | IP list Partner-v6 | role=AP | 443/TCP | 29 |
| 13 | CRM \| Prod | role=AP | IP list External | 53/TCP, 53/UDP | 8, 34, 35 |
| 14 | CRM \| Prod | role=AP | IP list Partner-v6 | 443/TCP | 37 |
| 15 | Backup \| Prod | app=CRM, env=Prod, role=DB | All Workloads | 873/TCP, marked `[check: no role label]` | 33 |
| 16 | Web \| Prod | app=CRM, env=Prod, role=AP | role=Web | 443/TCP | 32 |
| 17 | Web \| Prod | app=CRM, env=Prod, role=DB | role=Web | 443/TCP | 7 |

Points to note:

- In rule 6, 443/TCP has 1505 connections: traffic 3, 14 and 15 together.
- Rule 5 does not include mon01's OS=Linux label.
- Rule 7 holds only 51515/TCP, a port 49152 or above. The same peer's 443/TCP and the rest go into rule 6, and 51515/TCP gets a rule of its own.
- Rule 9 is disabled as a possible port scan. 10.200.0.10, in the same IP list, gets its own rule 10.
- Rules 2, 3 and 15 are for peers without a role label, so they allow every role of the peer's app and are marked `[check: no role label]`.
- Rules 15 to 17 go into the destination apps' policies, so they are shown under "Policies of other apps".
- Port 0 in traffic 18 gets no rule; only its count appears in the notes.
- IGMP in traffic 23 has no usable service, so it is left out of rule 4 and reported in the notes.

#### The "Needs review" list

This traffic gets no rule and goes into the "Needs review" list.

| Traffic used | Peer | Why no rule |
|---|---|---|
| 25 | jump01 | No app label |
| 6 | legacy01 | No labels |
| 38 | legacy01 | No labels |
| 11 | 10.9.9.9 | No IP list other than Any contains this address |
| 28 | 192.168.100.7 | It is in Internal's excluded range, and no IP list other than Any contains it |
| 36 | api.example.com, at 203.0.113.50 | No IP list other than Any contains this address. It is shown by the FQDN the PCE recorded |

Another test adds traffic from a workload with an app label but no env label. With `--env`, it goes into "Needs review"; without `--env`, it becomes a rule.

#### The verify result

The test `test_verify` checks that traffic 5, 8, 11, 24, 25, 28, 30, 36 and 38 are listed as traffic the draft does not allow. bkp01, which has no hostname, is shown by its name.

### What the other unit tests check

The other tests change the data above as far as each needs.

| Area | What is checked |
|---|---|
| Rules in the plan | Rules with more than 40 services are split. Ports 49152 and above go into a rule of their own |
| Traffic left out of the plan | Ports above `--max-port` get no rule |
| Choosing policies | Only an existing policy whose name and scope match is used. Otherwise, `plan` stops for the target app and leaves out the rules for a destination app |
| Writes by `plan` | Only requests that create asynchronous traffic queries and requests that delete them |
| `apply` | Only adds rules to the draft: it never changes or deletes existing rules, and never writes to a policy that is not in the plan. Before writing, it shows the PCE and org it writes to, the scope, the policies and the rules. Without a `yes` answer or `--yes`, it writes nothing. Running it twice adds no rule twice. If it stops midway, the record of added rules is kept, and running it again adds only the rest. Deny rules are refused |
| Write safety net | illumio-rf never provisions. Even if code tried to send a provision, any write outside the draft, or a write that changes or deletes something in the draft, the API client would stop it before sending |
| Talking to the PCE | When the PCE does not answer or a query disappears, only reads are retried. A certificate error stops at once without a retry |
| The "Needs review" list | IP addresses not in any IP list other than Any are shown one per line, busiest first, by FQDN when there is one. Peers with only ports 49152+ are only counted |
| Rules for sent traffic | None by default. `--outbound` accepts only `none` and `observed` |
| Saving the plan | The JSON file holds only what `apply` reads, and `apply` works from it. The .md file lists all rules and the whole "Needs review" list. The command's output shows only the 20 busiest peers |
| Plan safety | IP lists are chosen by how many addresses the whole list allows, and lists that hold every address are never used. A disabled existing rule is not treated as the same as an enabled one, and the rule is marked. `--min-connections` also applies inside the app. With `--no-traffic-allow`, labeled peers are listed under "Needs review" too. If a list cannot be read to the end, the plan stops |
| Checks before apply writes | If a policy's scope changed after the plan was made, or a rule in the plan is broken, nothing is written. If an unexpected error happens after a write, the record of added rules is kept |
| verify's verdict | If some flows have no draft decision, or the flows hit the limit, it does not say the workloads can move. ICMP flows of different types are not merged |
| Where the API key goes | `http://` URLs are refused. Requests go only to the configured PCE host and port, and redirects are not followed |
| Traffic queries | Queries the tool made are deleted after a timeout or an error too |
| Labels the peer lacks | With `--loc`, a peer without a loc label goes to "Needs review". With `--role`, a rule for a peer without a role label is marked `[check: no role label]` |
| Policies and rules in the draft | A policy the draft deletes stops the plan, a disabled policy gets a note, and a rule the draft deletes is not counted as existing |
| Traffic inside the app | With `--intra observed`, blocked traffic and possible scans are marked, with the evidence. With `--intra all`, the All Services rule is never disabled as a scan |
| IP lists and FQDNs | A list that also holds FQDNs is chosen after lists without them. A destination whose FQDN is in an FQDN-only list says so in "Needs review". For an IP list, the scan check counts the ports of each address, and two addresses with the same ports are both in the evidence |
| Traffic left out | Flows left out by `--exclude-port` and `--min-connections`, TCP and UDP flows without a port, and flows outside the scope are counted in the notes. TCP and UDP without a port get no rule |
| What apply shows and records | Rules are shown as made from the body that is written. A stop for any reason, Ctrl+C or a broken answer included, keeps the result file, and a rule whose answer was lost is recorded as `maybe added`. The result file is checked before the first write, and a second run keeps the rules of the first. A result file of another plan is refused. A rule is recorded even if printing it fails, and a 504 counts as `maybe added`. Unsupported settings such as `machine_auth` and broken values in any rule stop apply before the first write |
| Files | A plan file and a config file with a BOM are read, and a `%` in a config value is kept. The example is what the README command makes |
| Display and settings | Long port lists are shortened in the command's output. Protocols are shown by name. Settings are read from environment variables |

## Test on a real PCE

`tests/live_pce_test.py` runs the illumio-rf commands against a real PCE and checks the results. Pick one app whose traffic the PCE has recorded.

### Running the test on a real PCE

Connection details come from the same environment variables as illumio-rf; see "Setup" in the [detailed guide](usage.md). Run it from the repository folder, with `--app` and `--env` set to the app to test.

```
python tests/live_pce_test.py --app CRM --env Prod
python tests/live_pce_test.py --app CRM --env Prod --write --e2e
python tests/live_pce_test.py --app CRM --env Prod --bulk --large
```

Without options, only the tests that read from the PCE run. The options add tests that write to the PCE.

| Option | Tests added |
|---|---|
| `--write` | Creates test labels, a workload and policies, and tries `apply` on them |
| `--e2e` | Adds the target app's plan to the draft and checks it with `verify` |
| `--e2e-only` | Runs only the `--e2e` test |
| `--bulk` | Creates 510 test labels and checks that lists of more than 500 items are read |
| `--large` | Adds 300 rules to a test policy with `apply` |

Tests that write ask for `yes` before they start and before they delete what they made. Nothing is provisioned. Any write other than the ones the tests intend is stopped before it is sent.

### Required permissions

| Tests | Required role |
|---|---|
| Tests that read | Viewer |
| `--write`, `--e2e`, `--bulk`, `--large` | Admin |

### What is checked

| Tests | What is checked |
|---|---|
| Tests that read | `check` connects, and stops with a clear error when settings are missing. `plan` and `verify` work with every option. `apply` refuses an answer other than `yes`, a missing plan file, a file that is not a plan, a plan from another PCE or org, and a plan with a deny rule. Lists of more than 500 items are read. Connecting through a proxy works. Connecting with the CA in `ILLUMIO_CA_BUNDLE` works, and an unrelated CA stops with a certificate error. The traffic queries illumio-rf made are gone from the PCE at the end. The `update_type` values of the draft policies and rules are recorded |
| `--write` | Rules added with `apply` are in the draft. A second `apply`, and a rebuilt plan, add nothing. `--force` and `--ruleset-name` work. A policy with two scopes makes `plan` stop. The PCE accepts every kind of rule illumio-rf makes |
| `--e2e` | After the plan's rules are in the draft, the only traffic left in `verify`'s list is traffic to port 0, traffic covered by disabled rules, and traffic under "Needs review". `verify` must also have read flows and found a draft decision for every one, without hitting the limit |
| `--bulk` | A list of more than 500 labels is read in full |
| `--large` | 300 rules can be added with `apply`, and a second run adds nothing |

### What is created and deleted on the PCE

| Tests | Created | At the end |
|---|---|---|
| `--write` | Labels app=RF-TEST-APP, app=RF-TEST-APP-B and env=RF-TEST. The unmanaged workload rf-test-wl1. The IP list RF-TEST IPL. Draft policies whose names start with RF-TEST | All deleted |
| `--e2e` | The plan's rules, in the target app's policy and in the policies of the apps it talks to | Only the rules the PCE reported creating in that run are deleted. The changed policies stay in the draft, so revert them in Draft View |
| `--bulk` | 510 labels from app=RF-TEST-BULK-0001. Labels are not part of the draft and appear in the PCE at once. Creating and deleting them takes about 3 minutes | All deleted |
| `--large` | The label app=RF-TEST-APP-LARGE, a policy of the same name, and 300 rules | All deleted |

If a label or policy with one of these names already exists, the test stops without writing.

### Reading the results

The script's output shows `PASS` or `FAIL` for each test, then the totals and a list of the tests that failed.

Results are saved in the `live-test-out/` folder. `result.json` holds each test's name, result, problems found and command output. There are three results:

| Result | Meaning |
|---|---|
| `PASS` | It worked as expected |
| `FAIL` | It did not. The reasons are in `problems` |
| `observed` | No pass or fail; the behavior is recorded. For example, that a `--max-results` value above the limit was refused |

`live-test-out/` also holds the plan files the tests made. Every file there contains information from your PCE, so take care when you share them.
