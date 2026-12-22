# Ringfencing plan

- Scope: app=CRM, env=Prod
- Workloads: 2
- Traffic days: 35
- Outbound: observed
- Made: 2026-01-01T00:00:00Z
- Tool: 0.5.0

## Notes

- No service found for IGMP, so it was left out of: [illumio-rf] inbound from app=Monitor,env=Prod,role=Mon. Create a service on the PCE and add it.
- No rules were made for 6 peers, which are listed under 'Needs review'. Label them or add them to IP lists, then run the plan command again.
- 1 rules marked [check: was blocked] include traffic that the PCE blocked. Adding them to the draft opens that traffic. Keep them only if the traffic is needed.
- 1 rules marked [check: ports 49152+] use dynamic ports. These are often replies or traffic recorded in the wrong direction. Check them before you run the apply command, and remove them from the plan JSON if they are not needed.
- 1 peers used 100 or more ports and may be port scans. Their rules are disabled. Check them on the PCE before enabling them.
- Skipped 1 services on port 0, which usually come from IP fragments.
- Outbound rules go into the destination apps' policies, so other apps' policies change too.
- The plan covers only traffic seen in the last 35 days. Traffic that runs less often, such as monthly batch jobs, year-end work or DR failover, is not in it. Add rules for it before Full Enforcement, or plan again with a longer --days.
- Next: run the apply command, check with the verify command, review in Draft View and provision, then move the workloads to Full Enforcement.

## Rules

The apply command adds these rules to the draft policy.

### Policy: CRM \| Prod (new)

The target app's own policy. Not on the PCE yet. The apply command creates it with these rules.

| Rule | Direction | Source | Destination | Services | Connections | Peer IPs | policy_decision | Check |
|---|---|---|---|---|---|---|---|---|
| 1 | intra | All Workloads | All Workloads | All Services |  |  |  |  |
| 2 | in | app=Backup, env=Prod | role=DB | 5432/TCP | 20 |  | blocked 20 | check: was blocked |
| 3 | in | app=CRM, env=Dev | role=AP | 22/TCP | 1 |  | allowed 1 |  |
| 4 | in | app=Monitor, env=Prod, role=Mon | role=AP | 9100/TCP, 161/UDP | 584 |  | allowed 584 |  |
| 5 | in | app=Monitor, env=Prod, role=Mon | role=DB | S-ICMP, 161/UDP | 550 |  | allowed 550 |  |
| 6 | in | app=Web, env=Prod, role=Web | role=AP | 443/TCP, 8080-8083/TCP, 8443/TCP | 1575 |  | potentially_blocked 55, allowed 1520<br>443/TCP: potentially_blocked 5, allowed 1500, 8080/TCP: allowed 5, 8081/TCP: allowed 5, 8082/TCP: allowed 5, 8083/TCP: allowed 5, 8443/TCP: potentially_blocked 50 |  |
| 7 | in | app=Web, env=Prod, role=Web | role=AP | 51515/TCP | 2 |  | allowed 2 | check: ports 49152+ |
| 8 | in | app=Web, env=Prod, role=Web | role=DB | 445/TCP | 6 |  | allowed 6 |  |
| 9 | in | IP list Datacenter | role=DB | 1-120/TCP (disabled) | 120 | 10.200.0.9 | potentially_blocked 120 | scan? |
| 10 | in | IP list Datacenter | role=DB | 443/TCP | 3 | 10.200.0.10 | unknown 3 |  |
| 11 | in | IP list Internal | role=AP | 443/TCP, 8443/TCP | 19 | 192.168.10.5, 192.168.10.6, 192.168.9.9 | allowed 19 |  |
| 12 | in | IP list Partner-v6 | role=AP | 443/TCP | 6 | 2001:db8:10::5 | allowed 6 |  |
| 13 | out | role=AP | IP list External | 53/TCP, 53/UDP | 36 | 8.8.8.8 | allowed 36 |  |
| 14 | out | role=AP | IP list Partner-v6 | 443/TCP | 3 | 2001:db8:10::80 | allowed 3 |  |

### Policy: Backup \| Prod (new)

Policy of another app, app=Backup, env=Prod. Rules for traffic from the target app to that app go here. Not on the PCE yet. The apply command creates it with these rules. Tell the owner of that app before you run the apply command.

| Rule | Direction | Source | Destination | Services | Connections | Peer IPs | policy_decision | Check |
|---|---|---|---|---|---|---|---|---|
| 15 | out | app=CRM, env=Prod, role=DB | All Workloads | 873/TCP | 12 |  | allowed 12 |  |

### Policy: Web \| Prod (new)

Policy of another app, app=Web, env=Prod. Rules for traffic from the target app to that app go here. Not on the PCE yet. The apply command creates it with these rules. Tell the owner of that app before you run the apply command.

| Rule | Direction | Source | Destination | Services | Connections | Peer IPs | policy_decision | Check |
|---|---|---|---|---|---|---|---|---|
| 16 | out | app=CRM, env=Prod, role=AP | role=Web | 443/TCP | 40 |  | allowed 40 |  |
| 17 | out | app=CRM, env=Prod, role=DB | role=Web | 443/TCP | 7 |  | allowed 7 |  |

## Needs review

No rules were made for the traffic below, so the apply command will not allow it.

### Workloads without labels

| Direction | Peer | Services | Connections | What to do |
|---|---|---|---|---|
| inbound | env=Prod,role=Jump | 22/TCP (4) | 4 | The source has no app label, so a rule would allow every workload with the same labels, across apps. Add the app label, then run the plan command again. |
| inbound | workload legacy01 | ICMP (2) | 2 | The source workload has no labels. Label it, then run the plan command again. |
| outbound | workload legacy01 | 514/UDP (8) | 8 | The destination workload has no labels. Label it, then run the plan command again. |

### Sources not in any IP list (inbound)

Add them to IP lists, then run the plan command again. The busiest are listed first.

| FQDN | IP addresses | Services | Connections | Only ports 49152+ |
|---|---|---|---|---|
|  | 10.9.9.9 | 3389/TCP (1) | 1 |  |
|  | 192.168.100.7 | 443/TCP (1) | 1 |  |

### Destinations not in any IP list (outbound)

Add them to IP lists, then run the plan command again. The busiest are listed first.

| FQDN | IP addresses | Services | Connections | Only ports 49152+ |
|---|---|---|---|---|
| api.example.com | 203.0.113.50 | 443/TCP (5) | 5 |  |
