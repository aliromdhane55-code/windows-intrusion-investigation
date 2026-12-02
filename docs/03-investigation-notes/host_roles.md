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

### Query 1 — Kerberos / NTLM validation (`host_roles_q1_kerberos.esql`)
| Host | 4768 | 4769 | 4776 |
|---|---|---|---|
| NEWYORK | 14 | 28 | 1 |
| Other hosts | 0 | 0 | 0 |

### Query 2 — Role-indicating processes (`host_roles_q2_processes.esql`)
| Host | Process | Launches |
|---|---|---|
| SCRANTON | c:\windows\explorer.exe | 1 |

No other match in the 33-minute window.

### Query 3 — Logon types, 4624 (`host_roles_q3_logon_types.esql`)
| Host | Type 0 | Type 2 | Type 3 | Type 5 | Type 10 |
|---|---|---|---|---|---|
| NASHUA | | 8 | 14 | 3 | |
| NEWYORK | | | 199 | 2 | |
| SCRANTON | 1 | 7 | 5 | 56 | 2 |
| UTICA | — | — | — | — | — |

Total: 297 (matches inventory). **UTICA has no 4624 event in the dataset.**
SCRANTON type 0 and most type 5 logons are explained by its restart at 03:18:30–03:19:18 (pivot P1).

## 6. Interpretation
| Host | Supported role | Supporting evidence |
|---|---|---|
| NEWYORK | Domain Controller | 4768/4769 only on this host; 199 network logons; ADWS process |
| NASHUA | Workstation (probable) | Interactive logons type 2 |
| SCRANTON | Used interactively by a user; workstation more likely than server | Logon types 2 and 10, explorer.exe launch, restart requested on behalf of user `pbeesly` via RuntimeBroker.exe (P1) |
| UTICA | Unknown | No logon events in the window |

The initial hypothesis (SCRANTON = DC, based on event volume) was **contradicted** by the
evidence: Kerberos ticket events are recorded only on NEWYORK. Event volume does not indicate role.

## 7. Alternatives
- NASHUA: type 2 logons also occur when an administrator logs on to a server.
- SCRANTON: interactive and RDP use is possible on an administered server.
- UTICA: sessions opened before 02:55:23 UTC would not appear as 4624 in this window.

## 8. Confidence
| Host | Confidence | Reason |
|---|---|---|
| NEWYORK | High | Three independent indicators |
| NASHUA | Medium | One indicator type |
| SCRANTON | Medium | Interactive use and user-requested restart; server not excluded |
| UTICA | — | Insufficient evidence |

## 9. Limitations and next pivot
- Only 33 minutes of data: services and sessions started earlier do not appear.
- UTICA has no PowerShell, no System logs, and no 4624 in the window.
- Next: identify UTICA's role from other sources (Sysmon 1 processes, Sysmon 3 connections).
