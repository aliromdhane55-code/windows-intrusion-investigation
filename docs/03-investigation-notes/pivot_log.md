# Pivot Log

Each pivot follows the nine-step format defined in the investigation plan (section 6.2).
Queries are in `queries/esql/`; screenshots in `docs/05-images/`.

---

## P1 — Security channel spelling change on SCRANTON at 03:18:35 UTC

### 1. Question
Why does the Security log of SCRANTON change from `Channel = "Security"` to
`Channel = "security"` at 03:18:35 UTC, only on this host?

### 2. Evidence so far
- `Security` last seen 03:18:35, `security` first seen 03:18:35 (`security_channel_variants.esql`).
- Lowercase variant exists only on SCRANTON.
- One 4624 logon type 0 (SYSTEM) on SCRANTON at 03:19:09.
- A Sysmon Event ID 4 ("Sysmon service state changed: Started") on SCRANTON at 03:19:18,
  first noticed as a rejected document during import.

### 3. Hypotheses
- H1: The Security log was cleared or tampered with.
- H2: The collection agent was restarted or reconfigured.
- H3: SCRANTON was restarted.
- H4: A Windows update caused a restart (investigator's initial hypothesis).
- (Rejected during review: "RDP attack" based on 56 logons of type 5 — type 5 is a service
  logon, not RDP, which is type 10.)

### 4. Expected evidence (written before the queries)
| Hypothesis | Expected evidence |
|---|---|
| H1 Log cleared | RecordNumber restarts near zero; Security 1102 |
| H2 Agent only | RecordNumber continuous; no gap in activity; no shutdown events |
| H3 Restart | Shutdown and startup events (1074, 1100, 6006, 4608, 6005); gap in activity; burst of service logons after boot |
| H4 Update restart | As H3, with 1074 initiated by a Windows Update component under SYSTEM, update-related reason |

### 5. Investigation
| Query | Result |
|---|---|
| P1-A `p1_recordnumber_range.esql` | `Security`: 12,563 events, 70,082 → 82,644. `security`: 12,375 events, 82,645 → 95,019. Both ranges complete (max − min + 1 = count) and contiguous. |
| P1-B `p1_events_per_second.esql` | 39 of 61 seconds contain events; burst at 03:18:33–34 (801, 2,135); about 22 seconds with no events. [complete: exact silent interval] |
| P1-C `p1_shutdown_startup_events.esql` | See sequence below. |
| P1-D `p1_service_logons_per_minute.esql` | 56 type-5 logons: 03:02 (2), 03:05 (2), 03:14 (1), 03:18 (2), **03:19 (35)**, 03:20 (7), 03:21 (6), 03:22 (1). |

Sequence on SCRANTON (UTC):
| Time | Source / ID | Record | Event |
|---|---|---|---|
| 03:18:30 | System 1074 | 552 | `C:\Windows\System32\RuntimeBroker.exe` initiated the restart of SCRANTON on behalf of `DMEVALS\pbeesly` |
| 03:18:35 | Security 1100 | 82,576 | Event logging service shut down |
| 03:18:35 | System 6006 | 555 | Event log service stopped |
| 03:19:09 | security 4608 | 82,766 | Windows is starting up |
| 03:19:09 | security 4624 type 0 | 82,767 | SYSTEM logon |
| 03:19:11 | System 6005 / 6013 | 567 / 568 | Event log service started; uptime 19 seconds (boot ≈ 03:18:52) |
| 03:19:18 | Sysmon 4 | 392,877 | Sysmon service started |

### 6. Interpretation
- SCRANTON was **restarted**; the restart was requested at 03:18:30 through `RuntimeBroker.exe`
  on behalf of user `DMEVALS\pbeesly`.
- The Channel spelling change follows the restart: it is a collection/transport artifact.
- The Security log was **not cleared** and has **no missing records**.
- The 48 service logons between 03:19 and 03:21 are consistent with services starting after boot.

### 7. Alternatives
- H4 (update): [complete after reading the full 1074 Message — reason and shutdown type].
  A restart through `RuntimeBroker.exe` for a user is more consistent with a restart requested
  from the user session than with an automatic update, but this is not yet verified.
- Why `pbeesly` restarted the host is not established by this pivot.

### 8. Confidence
High that a restart occurred (four independent sources: System, Security, Sysmon, RecordNumber
continuity). High that the log was not cleared. Reason for the restart: not yet determined.

### 9. Limitations and next pivot
- **Telemetry gap:** Sysmon was not running on SCRANTON from 03:18:35 to 03:19:18 (~43 s).
- **Timestamp reliability:** records 82,7xx (after the 1100 shutdown event) carry timestamps
  03:18:36–37, before boot (~03:18:52). Likely clock not yet synchronized at boot.
  Around restarts, order events of a log by RecordNumber, not by time.
- Next pivot: activity of `pbeesly` on SCRANTON before 03:18:30 (Sysmon 1 process creations).
