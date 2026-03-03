# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

RMF (Risk Management Framework) is a collection of Bash scripts that automate KISA (Korea Internet & Security Agency) security vulnerability assessments and remediation on **Ubuntu 20.04+** systems. Scripts are based on the **2021 version** of the "주요정보통신기반시설 기술적 취약점 분석·평가 방법 상세가이드" (the reference PDF is in `docs/`). A migration to the 2026 version is planned after all items are complete.

Each script corresponds to a specific KISA security control item (U-01 through U-69), covering access control, service management, filesystem permissions, and network security. **Not all items are implemented yet** — the guide defines 73 Unix/Linux items and the current scripts cover a subset. Only the Linux section of the guide is relevant; other Unix variants (Solaris, HP-UX, AIX) are out of scope.

## Running Scripts

All scripts require root privileges:
```bash
sudo bash Ubuntu/U-01.sh
```

Scripts are interactive — they detect vulnerabilities first, then prompt the user (Y/n) before applying remediation. They cannot be run non-interactively via cron without modification.

## Architecture

### Script Structure (Ubuntu/U-XX.sh)

Each script follows a consistent 4-phase pattern:

1. **Init** — Sets up paths for `logs/`, `results/`, `backup/` directories relative to the script's location
2. **Detect** — Checks the system for the specific vulnerability, sets `DETECT_STATUS` to `PASS` or `FAIL`
3. **Remediate** — If FAIL, prompts user for confirmation, backs up affected files (timestamped `.bak`), applies fixes, re-runs detection to verify
4. **Write JSON** — Outputs structured results to `results/U-XX.json`

### Output Artifacts

Scripts produce three types of output, all relative to `Ubuntu/`:

| Output | Path | Behavior |
|--------|------|----------|
| Logs | `logs/U-XX.log` | Append-mode, timestamped, ANSI colors stripped |
| JSON results | `results/U-XX.json` | Overwritten each run (no history accumulation) |
| Backups | `backup/U-XX/` | Timestamped copies of files before modification |

### JSON Result Schema

```json
{
  "date": "ISO-8601 timestamp",
  "control_family": "NIST 800-53 control (e.g. AC-2, SC-7)",
  "check_target": "Description of what is checked",
  "discussion": "Pass/fail criteria explanation",
  "payload": {
    "severity": "high|medium|low",
    "threat": ["..."],
    "TTP": ["MITRE ATT&CK technique IDs"],
    "files_checked": ["..."]
  },
  "results": [
    { "phase": "detect", "status": "PASS|FAIL", ... },
    { "phase": "remediate", "status": "PASS|FAIL|SKIPPED", ... }
  ]
}
```

### Logging Convention

Scripts use color-coded log functions: `log_info` (white), `log_ok` (green), `log_detected` (yellow/orange), `log_error` (red), `log_backup` (white), `log_patched` (green). These are defined independently in each script (no shared library).

### Naming Gaps

Not all U-XX numbers are sequential. Some numbers are intentionally skipped (e.g., U-08, U-09, U-12–U-20, U-31, U-40, U-43, U-59). This mirrors the KISA guide's numbering scheme.

### Path Convention Variance

Most scripts use `$DIR/logs/`, `$DIR/results/`, `$DIR/backup/` relative to the script directory. A few scripts (e.g., U-22) use `$DIR/../KISA_LOG/`, `$DIR/../KISA_RESULT/`, `$DIR/../KISA_BACKUP/` — one level up from the Ubuntu directory.

## Documentation (docs/)

- **AI_integration_strategy.md** — Roadmap for evolving into an AI-native security platform (FastAPI backend, PostgreSQL, LLM integration, RAG pipeline, React dashboard)
- **splunk_integration_guide.md** — How to ingest script output into Splunk via Universal Forwarder, HEC, or Scripted Input
- **dashboard_tools_comparison.md** — Comparison of 7 visualization tools (Grafana, Superset, Kibana, etc.) for building a compliance dashboard

## Key Conventions for Script Development

- Scripts must run as root; check with `EUID` or `id -u` at entry
- Always back up files before modification using timestamped copies
- Log functions strip ANSI codes before writing to log files (via `sed -r 's/\x1B\[[0-9;]*[mK]//g'`)
- Detect functions should be re-runnable (called again after remediation to verify fixes)
- JSON output includes MITRE ATT&CK TTP mappings and NIST 800-53 control family references
- Comments and headers are written in a mix of Korean and English; user-facing prompts tend to be in English
- The `Zone.Identifier` files are Windows NTFS alternate data stream artifacts (from downloading on Windows) and should be ignored
