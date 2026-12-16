# Synthetic review: checkout

**State: Proposed; do not apply.** The sample represents one synthetic 24-hour window. It makes no claim about policy coverage or dependencies outside that window.

| Candidate | Consumer | Provider | Service | Evidence |
| --- | --- | --- | --- | --- |
| C-001 | checkout / web / test / lab | checkout / db / test / lab | TCP 5432 | F-001, 73 observations |

Confirm with the app owner that web-to-database access is expected and that the proposed label scope matches the intended workloads.

**Needs review:** F-002 (4 observations, TCP 443 to checkout/web). Source labels are missing. Identify the source and confirm the intended access before drafting a rule. No allowance proposed.
