# Windows Intrusion Investigation: From Suspicious Execution to Incident Report

**Status:** In progress — evidence inventory, data ingestion and validation complete; investigation starting.

A SOC/DFIR portfolio project: investigating a public APT29 adversary-emulation dataset
(OTRF Security-Datasets, Day 1) with a hypothesis-driven methodology, from an initial
suspicious execution to an evidence-based incident report.

## Dataset
- Source: OTRF Security-Datasets, `datasets/compound/apt29/day1` (GPL-3.0, not redistributed here)
- 196,081 Windows events, 4 hosts, 2020-05-02 02:55:23 → 03:28:17 UTC
- Integrity hashes: `docs/02-evidence-inventory/evidence_inventory.md`

## Tools
Elastic Stack (Security Onion 2.4.211, Kibana 9.0.8, ES|QL), Hayabusa 4.4.0, PowerShell, Git.
See `docs/02-evidence-inventory/tools.md`.

## Repository structure
- `docs/01-scope-and-plan/` — investigation plan and evidence matrix
- `docs/02-evidence-inventory/` — inventory, import validation, tools
- `docs/03-investigation-notes/` — investigation pivots
- `queries/` — reproducible PowerShell scripts, ingest pipeline, mappings, ES|QL queries
- `journal.md` — dated working notes

## Use of AI assistance
AI assistance was used for mentoring and scripting support. Investigation reasoning,
interpretations and conclusions are the author's own.
