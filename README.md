# illumio-rf

[日本語](README.ja.md)

illumio-rf is a command-line tool for ringfencing an application on the SaaS Illumio PCE. It builds allow rules from the traffic the PCE has recorded and adds them to the PCE draft. It also shows what you need to decide whether the app's workloads can move to Full Enforcement.

This README covers basic usage. Settings, what each command does, and the options are described in [the detailed guide](docs/usage.md).

## Contents

- [Ringfencing with this tool](#ringfencing-with-this-tool)
- [Ringfencing an app](#ringfencing-an-app)
- [Setup](#setup)
- [Basic usage](#basic-usage)
  - [Step 1: build a plan with the plan command](#step-1-build-a-plan-with-the-plan-command)
  - [Step 2: add the plan's rules to the draft with the apply command](#step-2-add-the-plans-rules-to-the-draft-with-the-apply-command)
  - [Step 3: check for Full Enforcement with the verify command](#step-3-check-for-full-enforcement-with-the-verify-command)
- [Examples](#examples)
- [Detailed guide](#detailed-guide)
- [Contributing](#contributing)
- [License](#license)

## Ringfencing with this tool

In this tool, ringfencing means the following:

- The unit is one app. An app is defined by its app and env labels, and `--loc` can narrow it to one location.
- By default, all traffic between the app's workloads is allowed. With `--intra observed`, only the ports that were used are allowed.
- Traffic the app receives is allowed from the traffic the PCE recorded, per peer label or IP list, on the ports that were used.
- Traffic the app sends is allowed when you give `--outbound`.
- Finally, the app's workloads move to Full Enforcement, and traffic that is not allowed is blocked.

## Ringfencing an app

To ringfence one app and move it to Full Enforcement, the tool and you do the following:

| Step | What the tool does | What you do |
|---|---|---|
| 1 | With `plan`, builds a plan of allow rules from the traffic the PCE recorded, and marks rules to check | Read the plan and delete rules you do not need. Give the peers under "Needs review" labels or IP lists, then build the plan again |
| 2 | With `apply`, adds the plan's rules to the draft | If some rules go into other apps' policies, tell the owners of those apps before you run `apply` |
| 3 | With `verify`, shows the traffic the rules in the draft do not allow | Decide whether to allow what is left, and add rules if so |
| 4 | | Review the added rules in Draft View in the PCE, and provision them |
| 5 | | Move the app's workloads to Full Enforcement in the PCE console |

A "plan" here is the list of allow rules that illumio-rf proposes.

Traffic the PCE recorded is not always traffic the business needs. The plan's rules simply allow what was recorded. The app owner and the security owner check in the PCE draft that the traffic is needed, and decide whether to provision.

## Setup

Python 3 is required. It has been tested with Python 3.14. Download or clone this repository and run the commands in its folder.

illumio-rf connects to the PCE with the API key of a user or a service account. Give the key's owner the Viewer role for the `check`, `plan` and `verify` commands, and the Admin role for the `apply` command.

Connection details are read from environment variables. Set them as below and check the connection with the `check` command.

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

## Basic usage

The example below ringfences the app labeled app=CRM and env=Prod.

### Step 1: build a plan with the plan command

The `plan` command reads the traffic the PCE has recorded for the target app's workloads and builds a plan of rules that allow it. It writes nothing to the PCE.

```
python -m illumio_rf plan --app CRM --env Prod -o plan-crm-prod.json
```

The plan is saved to plan-crm-prod.json, which `apply` reads, and plan-crm-prod.md, for people to read. A summary is printed. Read the plan itself in plan-crm-prod.md. Rules that need checking start with a mark such as `[check: …]`. The marks are explained in "Reading the plan" in the detailed guide.

By default, the plan only has rules for traffic the target app receives. Full Enforcement also blocks traffic the app sends, so prepare rules for it before you switch. `--outbound observed` also makes rules for the recorded traffic it sends.

Traffic with a workload that has no app label, with a workload that has no env label when `--env` is given, or with an IP address not in any IP list other than Any, gets no rule. It is listed under "Needs review" in plan-crm-prod.md instead. Label those peers or create IP lists for those addresses, then build the plan again.

### Step 2: add the plan's rules to the draft with the apply command

The `apply` command adds the plan's rules to the PCE draft. It does not provision.

```
python -m illumio_rf apply plan-crm-prod.json
```

The plan is printed and you are asked to type `yes`. When you do, the rules are added to the draft.

### Step 3: check for Full Enforcement with the verify command

The `verify` command shows the enforcement mode of the target app's workloads and the traffic that the rules in the draft do not allow. It writes nothing to the PCE.

```
python -m illumio_rf verify --app CRM --env Prod
```

The traffic shown is what the PCE would block under Full Enforcement. If the plan was made without `--outbound`, the traffic the target app sends stays here too. Decide whether to allow each flow. When nothing is left, provision in the PCE console and move the workloads to Full Enforcement.

## Examples

- [plan-crm-prod.md](examples/plan-crm-prod.md) and [plan-crm-prod.json](examples/plan-crm-prod.json): the plan that `plan --app CRM --env Prod --outbound observed -o plan-crm-prod.json` makes from the synthetic data of the unit tests. `python tests/make_example.py` makes them again without a PCE.
- [observed-flows.csv](examples/observed-flows.csv), [review.md](examples/review.md) and [review.json](examples/review.json): the review format first proposed in this repository.

## Detailed guide

[The detailed guide](docs/usage.md) covers:

- environment variables and the config file, label keys, and required permissions
- the rules `plan` builds, the policies it puts them into, how to read the plan, and its options
- what `apply` and `verify` do, and their options
- testing
- tested environments

## Contributing

See [Contributing](CONTRIBUTING.md) before opening a contribution. This is a community project.

## License

Apache License 2.0. See [LICENSE](LICENSE) for the full text.
