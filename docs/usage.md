# illumio-rf detailed guide

[日本語](usage.ja.md)

This guide describes the settings, and what each command does and its options. Basic usage is in the [README](../README.md).

The commands are used in the order of "Ringfencing an app" in the README: `plan`, `apply`, then `verify`. This guide covers them in that order, one section per command.

## Contents

- [Setup](#setup)
  - [Proxy](#proxy)
  - [Label keys](#label-keys)
  - [Required permissions](#required-permissions)
- [Build a plan with the plan command](#build-a-plan-with-the-plan-command)
  - [Rules in the plan](#rules-in-the-plan)
  - [--role and --loc](#--role-and---loc)
  - [Policies the rules go into](#policies-the-rules-go-into)
  - [Reading the plan](#reading-the-plan)
  - [Options for `plan`](#options-for-plan)
- [Add the rules to the draft with the apply command](#add-the-rules-to-the-draft-with-the-apply-command)
  - [Options for `apply`](#options-for-apply)
- [Check for Full Enforcement with the verify command](#check-for-full-enforcement-with-the-verify-command)
  - [Options for `verify`](#options-for-verify)
- [Testing](#testing)
- [Files](#files)
- [Tested environments](#tested-environments)

## Setup

This section describes the settings for connecting to the PCE.

Connection details are read from environment variables. illumio-rf connects with the API key of a user or a service account. Give the key's owner the role listed under "Required permissions".

- Users create their own API keys in the PCE console, under My API Keys in the user menu at the top right.
- Service accounts and their API keys are created in the PCE console under Access Management > Service Accounts.

Set the environment variables as below and check the connection with the `check` command.

PowerShell:

```powershell
$env:ILLUMIO_PCE = "xxx.illum.io:443"
$env:ILLUMIO_ORG_ID = "1"
$env:ILLUMIO_API_KEY = "api_xxxxxxxxxxxxxxxx"
$env:ILLUMIO_API_SECRET = "your-secret"
python -m illumio_rf check
```

bash:

```bash
export ILLUMIO_PCE=xxx.illum.io:443
export ILLUMIO_ORG_ID=1
export ILLUMIO_API_KEY=api_xxxxxxxxxxxxxxxx
export ILLUMIO_API_SECRET=your-secret
python -m illumio_rf check
```

When `Connected` is printed, you are ready.

These environment variables are read:

| Environment variable | Value |
|---|---|
| `ILLUMIO_PCE` | PCE host name and port, for example `xxx.illum.io:443` |
| `ILLUMIO_PCE_URL` | PCE URL, for example `https://xxx.illum.io:443`. Takes precedence when `ILLUMIO_PCE` is also set |
| `ILLUMIO_ORG_ID` | PCE Org ID |
| `ILLUMIO_API_KEY` | API key ID |
| `ILLUMIO_API_SECRET` | API key secret |
| `ILLUMIO_CA_BUNDLE` | Path to your company's CA certificate file, for when a company proxy inspects TLS traffic |

Instead of environment variables, you can use a config file. Copy `illumio.ini.example` to `illumio.ini` and edit it. The config file is looked up as `illumio.ini` in the folder where you run the command, then as `.illumio-rf.ini` in your home folder. To use a file elsewhere, give its path with `-c`. When a setting is in both, the environment variable wins. We recommend passing the API key secret in an environment variable rather than in the config file.

### Proxy

To connect to the PCE through a proxy, set the environment variable `HTTPS_PROXY` to the proxy's address. Without `HTTPS_PROXY`, the proxy in the Windows internet settings is used. Hosts in `NO_PROXY` are reached without the proxy.

```powershell
$env:HTTPS_PROXY = "http://proxy.example.com:8080"
```

For a proxy that needs a login, give it as `http://USER:PASSWORD@proxy.example.com:8080`. When the proxy inspects TLS traffic, also set `ILLUMIO_CA_BUNDLE` to your company's CA certificate file.

### Label keys

Illumio label types have a display name and a key. The display name appears in the PCE console; the key names the label type in the API. For example, the key of the standard label type Application is `app`.

illumio-rf finds label types by key. By default it uses the four standard keys.

| Purpose | Standard label type | Key |
|---|---|---|
| App | Application | `app` |
| Environment | Environment | `env` |
| Role | Role | `role` |
| Location | Location | `loc` |

If your PCE uses other keys, put them in the `[labels]` section of `illumio.ini`. Keys you leave out use the standard ones. The example below is for a PCE whose app key is `application` and whose location key is `site`.

```ini
[labels]
app = application
loc = site
```

### Required permissions

Give the API key's owner these roles, depending on the commands you use:

| Command | Required role |
|---|---|
| `check`, `plan`, `verify` | Viewer |
| `apply` | Admin |

`apply` adds rules not only to the target app's policy (rule set) but also to other apps' policies, so it needs a role that can edit all of those policies.

## Build a plan with the plan command

`plan` reads the traffic the PCE has recorded for the target app's workloads and builds a plan of rules that allow it. It writes nothing to the PCE.

The syntax is below. Replace APP with the target app's app label value, ENV with its env label value, and PLAN_FILE with the file to save the plan to.

```
python -m illumio_rf plan --app APP --env ENV -o PLAN_FILE
```

The plan is saved to two files:

| File | Contents |
|---|---|
| The JSON file given with `-o` | The plan that `apply` reads: the PCE and org, the policies, and the rules to add to the draft |
| A file with the same name and the extension .md | A report for people to read: the rules and the traffic behind them, the "Needs review" list and the notes, all in full |

For example, `-o plan-crm-prod.json` makes plan-crm-prod.json and plan-crm-prod.md.

With `-o`, the command's output shows only a summary, such as the number of rules and of peers that need review. Read the plan itself in the .md file. Without `-o`, the plan itself is shown in the command's output.

Example: build a plan from the last 35 days of traffic for workloads labeled app=CRM and env=Prod, and save it to plan-crm-prod.json

```
python -m illumio_rf plan --app CRM --env Prod -o plan-crm-prod.json
```

### Rules in the plan

From traffic between the target app's workloads and traffic the target app receives, these rules are made:

| Traffic | Policy the rule goes into | What the rule allows |
|---|---|---|
| Between the target app's workloads | The target app's policy | All Workloads to All Workloads, All Services |
| From another app's workloads to the target app | The target app's policy | From workloads with the source's app and env labels to the target app, on the recorded ports |
| From an IP address in an IP list to the target app | The target app's policy | From the narrowest IP list that contains the address to the target app |

The target app's policy is scoped to the target app's app and env labels. So All Workloads and "the target app" in its rules mean only the workloads in that scope. For `--app CRM --env Prod`, that is every workload with app=CRM and env=Prod, and no env=Dev workload.

Rules for traffic the target app sends depend on `--outbound`:

| `--outbound` | Rules made |
|---|---|
| `none`, the default | None. Full Enforcement also blocks the traffic the app sends, so prepare rules for it before you switch |
| `observed` | The rules in the table below, from the recorded traffic the app sends |

With `--outbound observed`, these rules are made:

| Traffic | Policy the rule goes into | What the rule allows |
|---|---|---|
| From the target app to an IP address in an IP list | The target app's policy | From the target app to the IP list that contains the address |
| From the target app to another app's workloads | The destination app's policy | From workloads with the target app's app and env labels to the destination app |

Traffic with the peers below gets no rule. The plan's "Needs review" list shows the peer, the ports and the number of connections. The list is written to the .md file. Without `-o`, it is also shown in the command's output.

| Peer | What to do |
|---|---|
| A workload with no app label | Add an app label to the peer and build the plan again |
| A workload with no env label, when `--env` is given | Add an env label to the peer and build the plan again. As a rule, it would allow the peer's app in every environment |
| An IP address not in any IP list other than Any | Create an IP list that contains the address and build the plan again |

IP addresses not in any IP list other than Any are listed one per line, sources and destinations apart, busiest first. When the PCE recorded an FQDN for an address, it is listed by the FQDN, with the IP address below. Addresses that talked only on ports 49152 and above are usually replies, so they are counted together on one line. In the command's output without `-o`, only the 20 busiest sources and the 20 busiest destinations get a line each.

```
=== Needs review: no rules were made for this traffic ===
  [outbound] destinations not in any IP list. Add them to IP lists, then run the plan command again.
    192.0.2.30          123/UDP             300 connections
    login.example.com   443/TCP             200 connections
      IPs: 203.0.113.10, 203.0.113.11
    update.example.org  80/TCP, 443/TCP     45 connections
      IP: 198.51.100.20
    12 more destinations, each only with ports 49152+ that are usually replies  12 connections
    Save the plan with -o to get a report that lists all of them.
```

Rules are built as follows:

- Consecutive ports are merged into ranges such as 22-24/TCP.
- Each rule's description records that illumio-rf made it, the date, and the period of traffic used.
- For protocols without ports, such as ICMP, an existing service such as S-ICMP is used.
- A rule with more than 40 services is split into rules of up to 40 services each, to stay within the PCE limit.

> Note: Traffic to port 0 gets no rule; its count is in the plan's notes.

### --role and --loc

`--role` applies to the rules that are made, and `--loc` applies to the scope being ringfenced. With `--loc`, the peers' loc labels also go into the rules.

The table below shows the differences when they are added to `--app CRM --env Prod`.

| | Without them | With `--role` | With `--loc Tokyo` |
|---|---|---|---|
| Workloads covered | All workloads with app=CRM and env=Prod | Same as without | Only those with loc=Tokyo |
| Target app side of a rule | All Workloads, that is, every workload in the policy's scope, for example every workload with app=CRM and env=Prod | The role label of the target app's workloads, for example role=DB | Same as without |
| Peer side of a rule | The peer's app and env labels | The peer's app, env and role labels | The peer's app, env and loc labels |
| Policy name and scope | `CRM \| Prod`, scope app=CRM, env=Prod | Same as without | `CRM \| Prod \| Tokyo`, scope app=CRM, env=Prod, loc=Tokyo |

With `--role`, the scope stays the same and rules are split by role, and each allows only the traffic that workloads with that role receive. For traffic received by workloads without a role label, the target app side of the rule is All Workloads, so it covers every workload in the policy's scope. For example, that is every workload with app=CRM and env=Prod, and no env=Dev workload.

With `--loc`, the scope being ringfenced is narrowed to one location, and each location gets its own policy. Its name joins the app, env and loc label values with " | ", as in `CRM | Prod | Tokyo`.

### Policies the rules go into

The target app's rules go into the policy whose name joins the app and env label values with " | ". For app=CRM and env=Prod, that is `CRM | Prod`.

What happens depends on whether the draft has a policy named `CRM | Prod`, and on its scope:

| `CRM \| Prod` in the draft | What happens |
|---|---|
| Does not exist | The plan creates `CRM \| Prod` |
| Exists, with exactly one scope, app=CRM and env=Prod | The rules go into that policy |
| Exists with the same name, but its scope does not match the target app, such as app=CRM and env=Dev | `plan` stops with an error |
| Exists, and besides app=CRM, env=Prod has another scope, such as app=CRM, env=Dev | `plan` stops with an error, because rules built from Prod traffic would also cover Dev workloads |

If `plan` stops with an error, rename that policy in the draft or give another name with `--ruleset-name`, then run `plan` again.

A policy with a different name is never used, even if its scope matches. If one exists, its name is shown in the plan's notes.

Rules for traffic the target app sends go into the destination app's policy, chosen by the same rules. If the destination app's policy hits an error condition, `plan` does not stop: it leaves those rules out and says so in the notes.

### Reading the plan

The plan's rules are grouped by policy and numbered from 1. This section applies to both the command's output and the .md file. Each rule shows the direction of its traffic:

| Shown | Direction |
|---|---|
| `intra` | Between the target app's workloads |
| `in` | Received by the target app's workloads |
| `out` | Sent by the target app's workloads |

Under each policy heading, the plan says why its rules go there and what to do. Rules that go into other apps' policies are grouped under "Policies of other apps". Before you run `apply`, let the owners of those policies know.

```
--- Policy: Web | Prod (existing)
    Policy of another app, app=Web, env=Prod. Rules for traffic from the target app to that app go here.
    Already on the PCE. The apply command adds these rules to it.
    Tell the owner of that app before you run the apply command.
```

Rules to check start with these marks:

| Mark | Rule | What to do |
|---|---|---|
| `[check: was blocked]` | A rule for traffic the PCE blocked. Adding it lets that traffic through | Keep it only if the traffic is needed |
| `[check: ports 49152+]` | A rule with only ports 49152 and above. The same peer's lower ports go into another rule. Most such traffic is replies or traffic recorded in the wrong direction | If it is not needed, delete this rule from the JSON file |
| `[disabled: possible scan]` | A rule for a peer that used at least `--scan-threshold` ports, 100 by default. Because it may be a port scan, the rule is planned disabled, with `[scan?]` at the start of its description | After you run `apply`, check it in the PCE console before you enable it |

49152 is where the port range that IANA set aside for replies and similar use begins. The range actually used for replies depends on the OS: by default 49152 to 65535 on Windows, and 32768 to 60999 on Linux. So with Linux peers, reply ports below 49152 can end up in rules without a mark.

For each rule, the plan shows the policy_decision of the traffic behind it, with the number of connections. When one rule mixes allowed and potentially_blocked, the .md file also breaks it down by port.

| policy_decision | Meaning |
|---|---|
| allowed | An existing rule allowed it |
| potentially_blocked | No rule allows it, but it went through because the workload is not in Full Enforcement |
| blocked | The PCE blocked it |
| unknown | The PCE recorded no decision |

Notes to check come at the end of the plan in the command's output, and under "Notes" at the top of the .md file.

The plan covers only traffic the PCE recorded during `--days`. Traffic that did not run in that period, such as monthly batch jobs, year-end work or DR failover, is not in it. If you have such traffic, add rules for it in the PCE console before Full Enforcement, or build the plan again with a longer `--days`.

To keep a rule out of the draft, delete it from `rules` in the JSON file before you run `apply`. The rule numbers in the command's output and in the .md file are the `id` values in the JSON file.

### Options for `plan`

| Option | Default | Meaning |
|---|---|---|
| `--app` | Required | The target app's app label value |
| `--env` | None | The target app's env label value. If omitted, workloads in every environment of the app are included |
| `-o`, `--output` | None | JSON file to save the plan to. A report with the same name and the extension .md is saved too |
| `--days` | 35 | How many days of traffic to read, counting back from now. 35 days includes monthly batch jobs |
| `--outbound` | `none` | How to build rules for traffic the target app sends: `none` or `observed`. See "Rules in the plan" |
| `--intra` | `all` | How to build the rule for traffic between the target app's workloads: `all` allows All Services, `observed` allows only the recorded ports |
| `--loc` | None | The target loc label value. See "--role and --loc" |
| `--role` | | Include role labels in the rules. See "--role and --loc" |
| `--min-connections` | 1 | Ports with fewer connections than this get no rule |
| `--exclude-port` | None | A destination port to leave out. Can be given more than once, for example `--exclude-port 135 --exclude-port 137` |
| `--max-port` | 0 | TCP and UDP ports above this get no rule. 0 means all ports get rules. To leave out replies and ephemeral ports, give a value such as 32767 |
| `--scan-threshold` | 100 | If one peer used this many ports or more, its rule is disabled as a possible port scan. 0 turns this check off |
| `--ruleset-name` | None | Name of the policy for the target app's rules. If omitted, the app and env label values are joined, as in `CRM \| Prod` |
| `--no-traffic` | | Read no traffic, and build only the rule for traffic between the target app's workloads |
| `--no-traffic-allow` | | Build no rules for traffic to or from outside the target app, and put all of it under "Needs review" |
| `--max-results` | 100000 | Maximum number of flows to fetch from the PCE. Up to 200000 |

## Add the rules to the draft with the apply command

`apply` adds the plan's rules to the PCE draft. It does not provision.

The syntax is below. Replace PLAN_FILE with the JSON file saved by `plan -o`.

```
python -m illumio_rf apply PLAN_FILE
```

First the PCE and org ID it writes to are printed with the plan's scope, policies and rules, and you are asked to type `yes`. When you do, the rules are added to the draft. Review them in Draft View, then provision in the PCE console.

Example: add the rules of plan-crm-prod.json to the draft and save the list of added rules to result-crm-prod.json

```
python -m illumio_rf apply plan-crm-prod.json --result result-crm-prod.json
```

Rules that already exist in the draft are not added again.

If `apply` stops midway, for example because the PCE does not answer, the rules added so far stay in the draft. Run `apply` again with the same plan file: it skips the rules already in the draft and adds only the rest. With `--result`, the rules added before the stop are also recorded in that file.

A warning is shown if the plan file is more than 7 days old.

> Note: The PCE draft is shared by everyone in the organization. If someone else provisions before you review, the added rules go live.

To undo the added rules before provisioning, revert the changed policies in Draft View.

### Options for `apply`

| Option | Meaning |
|---|---|
| `--yes` | Add the rules without asking for `yes` |
| `--result` | JSON file to save the hrefs of the added policies and rules to |
| `--force` | Add the rules even if the plan was built on a different PCE from the one you are connected to |

## Check for Full Enforcement with the verify command

`verify` shows what you need to decide whether the target app's workloads can move to Full Enforcement. It writes nothing to the PCE.

The syntax is below. Use the same APP and ENV values as for `plan`.

```
python -m illumio_rf verify --app APP --env ENV
```

It shows two things:

- The target app's workloads and the enforcement mode of each. Unmanaged workloads show `-`.
- The target app's traffic that the rules currently in the draft do not allow. Under Full Enforcement, the PCE would block it.

`verify` judges by the rules in the draft, so run it after `apply` and before provisioning.

Traffic to port 0, traffic covered by disabled `[scan?]` rules, and traffic under "Needs review" stay in the list. If the plan was made without `--outbound`, the traffic the target app sends stays too. Decide whether to allow it. When no other disallowed traffic is left, provision and move the workloads to Full Enforcement.

Example: check the workloads labeled app=CRM and env=Prod

```
python -m illumio_rf verify --app CRM --env Prod
```

### Options for `verify`

| Option | Default | Meaning |
|---|---|---|
| `--app` | Required | The target app's app label value |
| `--env` | None | The target app's env label value |
| `--loc` | None | The target loc label value |
| `--days` | 35 | How many days of traffic to read, counting back from now |
| `--max-results` | 100000 | Maximum number of flows to fetch from the PCE. Up to 200000 |
| `--json` | | Print the result as JSON |

## Testing

There are two kinds of tests: unit tests, which do not connect to a PCE, and a test that tries every command on a real PCE. How to run them and what each checks is in [tests.md](tests.md).

## Files

```
illumio_rf/
  cli.py        command-line handling
  client.py     PCE API client
  config.py     settings
  ringfence.py  traffic analysis, plan building, adding to the draft, verify
tests/          tests
```

## Tested environments

| Item | Tested |
|---|---|
| PCE | Illumio PCE 26.40 SaaS, REST API v2 |
| Connection to the PCE | Direct, and with a CA certificate file set in `ILLUMIO_CA_BUNDLE` |
| OS | Windows 11, Fedora Linux 44 on WSL |
| Python | 3.14 |
| Role of the API key's owner | Admin, Viewer |
| Scale | `apply` of 300 rules, 549 labels |
| Peers | Managed workloads, unmanaged workloads, IP addresses |
