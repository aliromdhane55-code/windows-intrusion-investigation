# Screenshots (evidence)

Screenshots illustrate results; the queries in `queries/esql/` are the reference.
Do not add screenshots showing passwords, usernames of your own accounts, or your lab IP.

## Included
| File | Shows |
|---|---|
| 03_hayabusa_results_summary.png | Hayabusa: 196,081 events read, detection counts |
| 04_hayabusa_top_alerts.png | Hayabusa top alerts (leads, not conclusions) |
| 05_data_view_final_mapping.png | Data view fields after final mapping (text + keyword) |
| 06_check_A_docs_per_part.png | Check A: 40,000 ×4 and 36,081 |
| 07_check_4_events_per_host.png | Check 4: events per host |
| 08_security_channel_variants.png | Security vs security per host and time |
| 10_host_roles_q1_kerberos.png | Kerberos events only on NEWYORK |
| 11_host_roles_q2_processes.png | Role-indicating processes |
| 12_host_roles_q3_logon_types.png | Logon types per host |
| 20_p1_recordnumber_continuity.png | P1-A: RecordNumber ranges, no gaps |
| 21_p1_events_per_second.png | P1-B: activity per second around the restart |
| 22_p1_shutdown_startup_events.png | P1-C: 1074, 1100, 6006, 4608, 6005, 6013, Sysmon 4 |
| 23_p1_logon_type0.png | SYSTEM logon type 0 at boot |
| 24_p1_service_logons_per_minute.png | P1-D: service logons cluster at 03:19 |

## To add yourself (take a new screenshot)
| File | Shows |
|---|---|
| 01_inventory_hashes.png | PowerShell: zip/JSON SHA-256 and 196,081 count |
| 02_timezone_check.png | Sysmon events: @timestamp = UtcTime = EventTime + 4 h |
| 05b_check_B_no_conflicts.png | Data view filtered on type "conflict" → no result |
| 09_check_8_security_case.png | Security 4658 with TO_LOWER = 10,973 |
| 25_p1_event_1074_full_message.png | Expanded 1074 event: full reason (tests the "update" hypothesis) |
