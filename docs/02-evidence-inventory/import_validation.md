# Import Validation (Elastic / Kibana 9.0.8)

The dataset was imported into Elasticsearch (Security Onion 2.4.211) as five NDJSON parts
(`apt29-day1-part01` … `part05`), queried through the data view `APT29 Day 1` (`apt29-day1-*`).
The import was accepted only after the results matched the independent PowerShell inventory.

## 1. Validation checks

| Check | Expected (PowerShell inventory) | Observed in Elastic | Pass |
|---|---|---|---|
| Split files (PowerShell) | 196,081 lines in 5 parts | 40,000 ×4 + 36,081 = 196,081 | ✅ |
| A — Documents per part | 40,000 ×4 and 36,081 | 40,000 ×4 and 36,081 | ✅ |
| B — Field type conflicts | None | None (final mapping) | ✅ |
| 3 — Total documents | 196,081 | 196,081 | ✅ |
| 4 — Events per host | SCRANTON 131,119 / NASHUA 29,056 / NEWYORK 23,935 / UTICA 11,971 | Identical | ✅ |
| 5 — Time range (UTC) | 02:55:23 → 03:28:17 | 02:55:23 → 03:28:17 | ✅ |
| 6 — Top Channel + EventID | Same as eventids_by_channel.csv | Same, except Security split by case (see §4) | ✅ |
| 7 — Channel totals | Sysmon 143,884; PowerShell/Operational 5,694; RDP logs 15 + 9; BITS 1 | Identical | ✅ |
| 8 — Security 4658 (case-insensitive) | 10,973 | 10,973 | ✅ |
| Timezone conversion | `@timestamp` = Sysmon `UtcTime` = `EventTime` + 4 h | Verified on Sysmon events | ✅ |

Queries: `queries/esql/check_*.esql`.

## 2. Timestamp normalization

- `EventTime` has no timezone; comparison with Sysmon `UtcTime` showed it is UTC−4.
- Ingest pipeline (`queries/kibana_pipeline.json`):
  - original `@timestamp` (collector receive time) renamed to `collector_timestamp`;
  - `EventTime` parsed with timezone `-04:00` into `@timestamp` (activity time, UTC).
- Kibana `dateFormat:tz` set to UTC.

## 3. Mapping problems found and fixed

Kibana inferred field types from a sample of part01. Windows events reuse field names with
different value formats, so later parts had documents rejected.

| Attempt | Rejected | Field and cause | Events affected |
|---|---|---|---|
| 1 | 161 (part02) | `Protocol` typed `long`, value `"tcp"` | Sysmon 3 (network connections) |
| 2 | 58 (part04) | `IpPort` typed `long`, value `"-"` | Security 4624 (logons) |
| 3 | 58 (part04) | `IpAddress` typed `ip`, value `"-"` | Security 4624 (logons) |
| 4 | 1 (part04) | `State` not in mapping, dynamically typed `long`, value `"Started"` | Sysmon 4 |
| 5 | 0 rejected, but type conflicts between parts | Parts imported with different mapping versions / dynamic types | Many fields (`DestinationIp`, `Initiated`, …) |

**Final solution** (`queries/kibana_mappings_final.json`): uniform mapping.
- Explicit types only for `@timestamp`, `collector_timestamp` (date), `EventID`, `RecordNumber` (long),
  `Channel`, `Hostname` (keyword).
- All other fields: dynamic templates → `text` + `.keyword` copy, whatever the first value.
- All five parts deleted and reimported with this mapping. Result: 0 rejected, 0 conflicts.

Earlier versions kept for traceability: `kibana_mappings_v1.json`, `kibana_mappings_v2.json`.

**Why it mattered:** the rejected events were network connections and logons, the core
evidence for questions Q2, Q6 and Q7. Without validation, the report could have stated
"not observed" for evidence that existed but was never imported.

## 4. Data quality finding: `Security` vs `security`

- PowerShell `Group-Object` is case-insensitive; Elasticsearch `keyword` is case-sensitive.
- The Security channel appears as both `Security` and `security`.
- Proof it is only a case difference: Check 8 returns 10,973 with `TO_LOWER(Channel)`.
- Rule for all queries: compare with `TO_LOWER(Channel)`.
- Observation (open question):- Cause identified (pivot P1): SCRANTON was restarted between 03:18:30 and 03:19:18 UTC.
  After the restart, the collector writes the channel name in lowercase. RecordNumbers are
  continuous across both spellings (70,082 → 95,019, no gaps): no events lost, log not cleared.

## 5. Screenshots
See `docs/05-images/` (files 05–08).