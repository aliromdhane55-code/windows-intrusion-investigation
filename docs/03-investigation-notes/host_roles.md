# Preliminary Pivot: Host Roles

## 1. Question
What is the role of each host (Domain Controller, member server, workstation)?
The same event (e.g. many network logons) means different things on a DC and on a workstation.

## 2. Evidence so far
- Four hosts: SCRANTON (131,119 events), NASHUA (29,056), NEWYORK (23,935), UTICA (11,971).
- A Sysmon 3 record on NEWYORK shows `C:\Windows\ADWS\Microsoft.ActiveDirectory.WebServices.exe`.

## 3. Initial hypothesis (written before the queries)
> SCRANTON is the Domain Controller because it has the highest number of events;
> the other hosts are workstations.

## 4. Expected evidence
| Role | Expected evidence |
|---|---|
| Domain Controller | Kerberos 4768/4769, AD processes (ADWS, ntds, dns.exe), many 4624 type 3 |
| Workstation | Interactive logons (4624 type 2/10/11), user applications (explorer, browser, Office) |
| Member server | Specific services, few interactive sessions, no Kerberos 4768 |

## 5. Investigation

### Query 1 — Kerberos / NTLM validation (`queries/esql/host_roles_q1_kerberos.esql`)
| Host | 4768 | 4769 | 4776 |
|---|---|---|---|
| NEWYORK | 14 | 28 | 1 |
| Other hosts | 0 | 0 | 0 |

### Query 2 — Role-indicating processes (`queries/esql/host_roles_q2_processes.esql`)
| Host | Process | Launches |
|---|---|---|
| SCRANTON | c:\windows\explorer.exe | 1 |

No other match in the 33-minute window.

### Query 3 — Logon types (`queries/esql/host_roles_q3_logon_types.esql`)
| Host | Type 0 | Type 2 | Type 3 | Type 5 | Type 10 |
|---|---|---|---|---|---|
| NASHUA | | 8 | 14 | 3 | |
| NEWYORK | | | 199 | 2 | |
| SCRANTON | 1 | 7 | 5 | | 2 |
| UTICA | [to complete: missing 10th row, expected 56 logons] | | | | |

(Sum of visible rows: 241 of 297 Security 4624 events.)

## 6. Interpretation
| Host | Supported role | Supporting evidence |
|---|---|---|
| NEWYORK | Domain Controller | 4768/4769 only on this host (Q1); 199 network logons (Q3); ADWS process |
| NASHUA | Workstation (probable) | Interactive logons type 2 (Q3) |
| SCRANTON | Used interactively; workstation vs server not determined | Logon types 2 and 10, explorer.exe launch (Q2, Q3) |
| UTICA | Unknown | [to complete with Q3 result] |

The initial hypothesis (SCRANTON = DC, based on event volume) was **contradicted** by the
evidence: Kerberos ticket events are recorded only on NEWYORK. Event volume does not indicate role.

## 7. Alternatives
- NASHUA: type 2 logons also occur when an administrator logs on to a server.
- SCRANTON: interactive and RDP logons are possible on both workstations and administered servers.

## 8. Confidence
| Host | Confidence | Reason |
|---|---|---|
| NEWYORK | High | Three independent indicators |
| NASHUA | Medium | One indicator type |
| SCRANTON | Low (exact type) | Interactive use shown, type not distinguished |
| UTICA | — | Insufficient evidence so far |

## 9. Limitations and next pivot
- Only 33 minutes of data: services started earlier do not appear in Sysmon 1.
- UTICA has no PowerShell and no System logs.
- Next: identify UTICA's logon types; check whether SCRANTON's type 0 logon coincides with the
  `Security` → `security` change at 03:18:35 UTC (`queries/esql/scranton_logon_type0.esql`).
