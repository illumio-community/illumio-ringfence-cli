# Contributing

For the initial CLI contribution, please describe the supported PCE API or input format and version, label mapping, and how the tool handles missing or ambiguous labels. Include a small synthetic fixture and expected output so reviewers can reproduce the result offline.

## Safety and review boundaries

- `plan` must be read-only, with rule candidates separated from unresolved flows. Do not turn unknown labels, unmatched IPs, or broad any-to-any flows into allowances.
- An explicit, opt-in `apply` command may add reviewed candidates to draft policy only. Show the target organization, application, ruleset and planned changes before writing. Do not change unrelated draft rules, provision policy, change enforcement or modify active policy.
- The application and security owners must review the draft in the PCE and decide separately whether to provision. Observed traffic is evidence, not authorization.
- Include synthetic fake-PCE tests for read-only planning, explicit draft-only writes, unresolved flow handling, repeat runs without duplicate rules, and partial API failures. Verify the CLI does not call provisioning or enforcement APIs. Report partial changes clearly so a human can review and recover.
- Use the minimum required PCE permissions. Never commit credentials, tokens, real traffic exports, hostnames, internal addresses or customer details. Tests and published examples must use synthetic data.

Discuss the contribution license with the maintainers before merging implementation code. This scaffold does not select a license for anyone else's work or accept third-party code on their behalf.
