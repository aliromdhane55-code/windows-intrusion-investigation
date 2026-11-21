# Investigation Plan
## Windows Endpoint Intrusion Investigation — dmevals.local

**Project:** From Suspicious Execution to Incident Report  
**Environment:** dmevals.local  
**Investigation period:** 2020-05-02 02:55:23 – 03:28:17 UTC  
**Status:** Planning  
**Investigation deadline:** December 20, 2026

---

# Section 1 — Main Investigation Question

The investigation will answer the following main question:

> Starting from a suspicious command execution observed on a host in the dmevals.local environment, what activity occurred, was it malicious, what was affected, and what can and cannot be established from the available telemetry?

The specific investigation target (hostname, timestamp, process, and triggering event) will be selected during Milestone 4.

The investigation must establish:

- What triggered the suspicious execution?
- Which account and security context were involved?
- What happened before and after the execution?
- Was the activity malicious, legitimate, or inconclusive?
- Were persistence, credential access, or lateral movement observed?
- What systems and resources were potentially affected?
- Which conclusions are supported by evidence, and which remain uncertain?

# Section 2 — Scope and Limitations

## 2.1 Investigation Scope

The investigation is restricted to the available Windows telemetry from four machines:

- SCRANTON
- NASHUA
- NEWYORK
- UTICA

**Available time window:**

2020-05-02 02:55:23 UTC → 2020-05-02 03:28:17 UTC

**In scope:**
- Windows Security Event Logs.
- Sysmon telemetry.
- PowerShell logs.
- System and service events.
- WMI-Activity logs.
- Process execution and parent-child relationships.
- File, registry, authentication, and network activity.

**Out of scope:**
- Email communications and phishing evidence.
- External firewall and proxy telemetry.
- Network packet captures (PCAPs) and Zeek logs, unless later justified by an investigation question.
- Direct malware reverse engineering or static analysis, since the investigation relies on logs rather than collected binaries.
- Activities outside the available collection window.

## 2.2 Investigation Rules

1. **Treat the dataset as a real incident.** Although the environment is known to be simulated, the investigation must follow normal SOC procedures without assuming the final outcome.

2. **Do not consult the emulation plan before completing the investigation report.** The objective is to reach independent conclusions from the available evidence.

3. **Declare prior knowledge.** Before the investigation, the investigator viewed the OTRF Security-Datasets `datasets/compound/apt29/day1` directory page in order to download the dataset.
   [KEEP ONE LINE AND DELETE THE OTHER TWO:]
   [What was seen: only the list of files and their names.]
   [What was seen: the file list and a general description of the dataset.]
   [What was seen: the file list and a description that mentions some attack steps: <describe briefly>.]
   The emulation plan, hackathon videos, and public write-ups of the APT29 evaluation were not consulted. This exposure is declared to keep the investigation transparent.

4. **Separate facts from hypotheses.** Every important conclusion must be supported by an identifiable event or explicitly marked as an inference.

5. **Respect telemetry limitations.** An event not found in the dataset does not automatically prove that the corresponding activity did not happen.

## 2.3 Preliminary Question: Host Roles

Before interpreting authentication and network activity, determine the role of each machine using available evidence rather than assumptions.

> Determine host roles from evidence (not from assumptions).

Questions to investigate:

- Which machine is the Domain Controller?
- Which machines are workstations?
- Are any machines application or infrastructure servers?
- What evidence supports each classification?

Potential evidence includes hostname information, domain-related activity, services, process execution, authentication patterns, and network relationships.

Host roles will influence the interpretation of events such as 4624, 4672, and network connections. For example, a high volume of network logons (4624, Logon Type 3) is expected on a Domain Controller but unusual on a user workstation.

# Section 3 — Initial Evidence Requirements

The investigation must begin with a documented triggering event.

The initial alert must contain:

| Required information | Description |
|---|---|
| Timestamp | Exact event timestamp in UTC |
| Hostname | Machine where the activity occurred |
| Username | Account associated with the execution |
| Process | Executed process name |
| Command line | Full available command line |
| Parent process | Process responsible for launching the command |
| Process ID | PID of the executed process |
| Parent Process ID | PID of the parent process |
| Event reference | Log source, Event ID, and RecordNumber |

**Potential sources:**
- Sysmon Event ID 1.
- Windows Security Event ID 4688.

The specific alert will be selected during Milestone 4.

The triggering event must be preserved as the starting point of the investigation, not merely described from memory.

# Section 4 — Investigation Hypotheses

Several explanations must be considered before reaching a conclusion. Keeping a single hypothesis from the start creates confirmation bias: the analyst looks only for supporting evidence, discounts contradicting evidence, and stops investigating too early.

| Hypothesis | Expected supporting evidence |
|---|---|
| **H1 — Malicious activity** | Unusual parent process, encoded or obfuscated command, suspicious execution chain, persistence indicators, credential-access indicators, unusual external connections, or unexpected account usage. |
| **H2 — Legitimate administration** | Known administrative account, recognizable management tools, execution consistent with maintenance activities, and no supporting evidence of concealment or malicious objectives. |
| **H3 — Automated software activity** | Known system service as parent, SYSTEM account, recurring execution patterns, and binaries located in expected directories. |
| **H4 — Inconclusive** | Available evidence is insufficient to distinguish between malicious, legitimate, or automated activity. |

**Important:** H4 is a valid professional conclusion. An investigation must not force a malicious or benign classification when the available telemetry does not support it.

Each hypothesis must be evaluated using evidence, not assumptions.

# Section 5 — Evidence Matrix

The evidence matrix connects each investigation question to the available telemetry, the analysis method, and the known limitations.

### Overview

| # | Investigation question | Main sources | Status |
|---|---|---|---|
| Q1 | What launched the suspicious command? | Sysmon 1, Security 4688 | Open |
| Q2 | Which account and security context were involved? | Sysmon 1, Security 4624 / 4672 / 4648 | Open |
| Q3 | What PowerShell code was executed? | PowerShell 4104 / 4103 / 800 | Open |
| Q4 | What happened after the suspicious execution? | Sysmon 1 / 11 / 23 / 12 / 13 | Open |
| Q5 | Was persistence established? | System 7045, Sysmon 13, WMI-Activity | Open |
| Q6 | Were there network communications? | Sysmon 3 / 22, Security 5156 | Open |
| Q7 | Was lateral movement observed? | Security 4624 / 4648, Sysmon 3, TerminalServices | Open |
| Q8 | Can the initial access vector be established? | All available logs | Open |
| Q9 | Was there an attempt to access credentials? | Sysmon 10, Security 4648 / 4624 / 4672 | Open |
| Q10 | Was an account created or given privileges? | Security 4720 / 4722 / 4728 / 4732 / 4756, command lines | Open |

### Q1 — What launched the suspicious command?
- **Required evidence:** process execution and parent process.
- **Available sources:** Sysmon 1 (447), Security 4688 (460).
- **Method:** reconstruct the process tree using ProcessGuid, PID, ParentProcessGuid, and ParentProcessId.
- **Known limitations:** 13 process creations appear in 4688 but not in Sysmon 1 (NASHUA: 2, SCRANTON: 11). Different host coverage was tested and rejected; Sysmon filtering or collection timing remain possible. Investigated only if relevant to the alert.

### Q2 — Which account and security context were involved?
- **Required evidence:** process user, authentication session, and privileges.
- **Available sources:** Sysmon 1 (`User` field), Security 4624 (297), 4672 (212), 4648 (15).
- **Method:** correlate process execution with authentication sessions using Logon ID and timestamps.
- **Known limitations:** no Event ID 4625 observed. This does not rule out credential abuse: an attacker using valid stolen credentials would generate only successful logons (4624).

### Q3 — What PowerShell code was executed?
- **Required evidence:** script contents and execution context.
- **Available sources:** PowerShell 4104 (414), 4103, 800.
- **Method:** examine Script Block Logging and correlate script activity with process execution.
- **Known limitations:** no PowerShell logs available on UTICA (see 5.1).

### Q4 — What happened after the suspicious execution?
- **Required evidence:** child processes, file activity, and registry modifications.
- **Available sources:** Sysmon 1, 11, 23, 12, 13.
- **Method:** correlate process activity using ProcessGuid and timestamps. Filter registry events by the suspicious process (ProcessGuid) and by persistence-related key paths (e.g., Run keys, Services).
- **Known limitations:** registry telemetry is extremely noisy (78,000+ events) and must be filtered rather than reviewed exhaustively.

### Q5 — Was persistence established?
- **Required evidence:** services, scheduled tasks, registry Run keys, and WMI subscriptions.
- **Available sources:** System 7045 (5), Sysmon 13, WMI-Activity.
- **Method:** examine service installation, registry modifications, task-related activity, and WMI evidence.
- **Known limitations:** Security 4698 and Sysmon 19–21 were not observed. No System log on UTICA. Some persistence mechanisms may therefore be difficult to assess.

### Q6 — Were there network communications?
- **Required evidence:** network connections and DNS activity.
- **Available sources:** Sysmon 3 (1,229), Sysmon 22 (81), Security 5156.
- **Method:** correlate the connection with the initiating process (Sysmon 3 + Sysmon 1), DNS queries (Sysmon 22), destination, and timing pattern. Use PCAPs only if host evidence justifies it.
- **Known limitations:** a network connection alone does not establish command-and-control activity.

### Q7 — Was lateral movement observed?
- **Required evidence:** connections between the four machines and remote authentication sessions.
- **Available sources:** Security 4624 (Logon Types 3/10), 4648, Sysmon 3, TerminalServices logs.
- **Method:** correlate remote logons, account usage, source/destination hosts, and timestamps.
- **Known limitations:** RDP-related logs are available only on SCRANTON, limiting visibility into RDP activity on the other machines.

### Q8 — Can the initial access vector be established?
- **Required evidence:** activity preceding the first suspicious execution.
- **Available sources:** all available logs.
- **Method:** reconstruct the earliest observable activity and identify possible preceding events.
- **Known limitations:** collection starts at 02:55:23 UTC. Activities before this timestamp cannot be established from this dataset.

### Q9 — Was there an attempt to access credentials?
- **Required evidence:** access to credential-storing processes and explicit credential use.
- **Available sources:** Sysmon 10 (39,283), Security 4648 (15), 4624 (297), 4672 (212), Sysmon 1.
- **Method:** filter Sysmon 10 on access to `lsass.exe`, then correlate the source process with process execution and logon context.
- **Known limitations:** Sysmon 10 is very noisy because system processes routinely access each other. Event 4648 indicates explicit credential use, not necessarily credential theft.

### Q10 — Was an account created or given privileges?
- **Required evidence:** account creation, group membership changes, and related commands.
- **Available sources:** Security 4720, 4722, 4728, 4732, 4756; Sysmon 1 / Security 4688 command lines.
- **Method:** targeted event search, then command-line review (e.g., `net user`, `net localgroup`).
- **Known limitations:** none of these Security events were observed (query validated against known events). Command lines still need to be reviewed during the pivots.

## 5.1 Important Telemetry Limitations: UTICA

UTICA has Sysmon, Security, and WMI-Activity logs, but no PowerShell logs and no System log.

| Investigation question | Status on UTICA | Reason |
|---|---|---|
| Process execution | Possible | Sysmon 1 and Security 4688 available |
| Account and logon context | Possible | Security log available |
| Network connections and DNS | Possible | Sysmon 3 and 22 available |
| File and registry activity | Possible | Sysmon 11, 12, 13 available |
| Credential access | Possible | Sysmon 10 available |
| PowerShell script content | Not possible | No PowerShell logs (4103, 4104, 800) |
| Service installation | Partial | No System log, so no Event ID 7045. Only indirect evidence through Sysmon 13 (service registry keys) and Sysmon 1 |

**Investigation limitation:** the content of PowerShell scripts executed on UTICA cannot be reconstructed, and service installations on UTICA cannot be directly confirmed through Event ID 7045. The absence of these events does not prove that the activity did not occur.

## 5.2 Evidence Interpretation Rules

The following distinctions must be maintained throughout the investigation:

- An absent event is not proof that an activity never occurred.
- A suspicious command is not automatically malicious.
- A network connection is not automatically command-and-control.
- An authentication event is not automatically evidence of lateral movement.
- An observed persistence-related event does not automatically establish malicious persistence.
- An empty query result is trusted only after the query has been validated against events known to exist.

# Section 6 — Expected Deliverables

All investigation findings must be documented and reproducible.

## 6.1 Initial Alert

**File:** `initial_alert.md`

Documents the triggering event, including:
- Hostname and timestamp.
- Account and process information.
- Command line.
- Parent process.
- Original event reference.
- Initial reason for suspicion.

## 6.2 Investigation Pivot Log

**File:** `pivot_log.md`

Every important pivot follows the same nine-step, hypothesis-driven format:

1. **Question:** What am I trying to establish?
2. **Evidence so far:** What do I actually know at this point?
3. **Hypotheses:** Which explanations could account for the observations?
4. **Expected evidence:** What would I expect to find if each hypothesis were true? (Written before running the query, to avoid fitting results to a preferred story.)
5. **Investigation:** Which query, event, or artifact I examine, and why.
6. **Interpretation:** What the results establish.
7. **Alternatives:** Which benign explanations or competing hypotheses remain.
8. **Confidence:** How strongly the evidence supports the conclusion (High / Medium / Low, with justification).
9. **Next pivot:** What to examine next, and why.

## 6.3 Timeline

**File:** `timeline.csv`

A chronological timeline in UTC containing:
- Timestamp.
- Hostname.
- Event ID.
- Channel or log source.
- RecordNumber.
- Process and account information when available.
- Event description.
- Investigation significance.
- Evidence reference.

## 6.4 Detection Rule

One detection rule must be developed and tested.

The deliverable must include:
- Detection objective.
- Detection logic.
- Relevant event sources.
- Expected behavior.
- Test procedure.
- Observed results.
- False-positive considerations.
- Known limitations.

## 6.5 Executive Summary

A concise report intended for management.

It must communicate:
- What happened.
- Whether malicious activity was established.
- Potentially affected systems.
- Main findings.
- Business or security impact.
- Remaining uncertainties.
- Recommended actions.

## 6.6 Technical Investigation Report

A detailed report containing:
- Investigation methodology.
- Initial alert.
- Evidence and investigation pivots.
- Process execution analysis.
- Authentication analysis.
- PowerShell investigation.
- Persistence analysis.
- Network investigation.
- Lateral movement assessment.
- Timeline.
- Detection rule.
- Conclusions and limitations.

# Section 7 — Investigation Completion Criteria

The investigation will be considered complete when the following criteria are satisfied.

## 7.1 Evidence-Based Conclusions

Every question in the evidence matrix must receive one of three statuses:

- **Confirmed:** Direct supporting evidence establishes the finding.
- **Not supported by evidence:** The investigation found no supporting evidence within the available telemetry and scope. This does not prove the activity never occurred.
- **Inconclusive:** Available evidence is insufficient to establish or reject the finding.

Each status must include references to the relevant events.

## 7.2 Traceable Timeline

Every significant timeline entry must reference an identifiable event containing:

- Hostname.
- Log source or channel.
- Event ID.
- RecordNumber.
- Timestamp in UTC.

The timeline must allow another analyst to independently locate and verify the original evidence.

## 7.3 Documented Limitations

All significant limitations must be explicitly documented, including:

- Missing PowerShell telemetry on UTICA.
- Missing System log on UTICA (no Event ID 7045 visibility).
- Missing authentication failure events (4625).
- Missing scheduled-task creation events (4698).
- Missing Sysmon WMI events (19–21).
- Limited RDP visibility.
- Registry event volume.
- Collection start and end boundaries.
- Any unresolved inconsistencies between telemetry sources.

## 7.4 Reproducibility

Another analyst should be able to follow the investigation pivots, reproduce the queries, and verify the main conclusions using the available dataset.

## 7.5 Time Constraint

**Final investigation deadline: December 20, 2026.**

The investigation (Milestones 4–6) must be completed by this date, even if some questions remain unanswered.

Any unresolved questions must be documented in the final report under **Limitations and Unresolved Questions**.

The investigation must prioritize evidence quality and traceability over attempting to answer every question without sufficient evidence.

---

# Final Investigation Principle

> The objective is not to prove that an attack happened. The objective is to determine, through verifiable evidence, what happened, what can be established, what remains uncertain, and why.

A professional investigation must be reproducible, evidence-driven, and transparent about its limitations.
