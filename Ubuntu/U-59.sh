#!/bin/bash
# U-59: 숨겨진 파일 및 디렉터리 검색 및 제거 — 관리자 직접 점검 필요 (자동 탐지 불가)

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_FILE="$DIR/logs/U-59.log"
JSON_FILE="$DIR/results/U-59.json"

DETECT_STATUS="SKIPPED"
REMEDIATE_STATUS="SKIPPED"

# ==============================================================================

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")"
}

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log()          { echo -e "$*"; log_file "$*"; }
log_info()     { echo -e "\033[37m[INFO] $*\033[0m";            log_file "[INFO] $*"; }
log_ok()       { echo -e "\033[32m\033[1m[OK] $*\033[0m";       log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }

# ==============================================================================

detect() {
    log "============================================================="
    log "\t\t[U-59] Hidden Files and Directories Search"
    log "============================================================="
    log_info "Time: $TS"
    log_info "This item cannot be automatically assessed."
    log_info "Whether a hidden file is unnecessary or suspicious requires administrator judgment."

    log "\n================== Administrator Checklist =================="
    log_info "Search for hidden files and directories:"
    log_info "  # find / -xdev -name '.*' -type f 2>/dev/null"
    log_info "  # find / -xdev -name '.*' -type d 2>/dev/null"
    log_info "Review each result and remove unnecessary or suspicious files:"
    log_info "  # rm -f <hidden_file>"

    log "\n======================= Detect Result ======================="
    log_detected "Detect Status: SKIPPED"
    log_detected "This item requires direct inspection and judgment by an administrator."
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["SI-3", "CM-6"],
    "check_target": "Hidden files and directories search and removal",
    "discussion": "Compliant: Unnecessary or suspicious hidden files and directories have been deleted. Vulnerable: Unnecessary or suspicious hidden files and directories are left unaddressed.",
    "check_content": "# find / -xdev -name '.*' -type f 2>/dev/null\n# find / -xdev -name '.*' -type d 2>/dev/null",
    "fix_text": "Review each hidden file and remove unnecessary or suspicious ones.\n# rm -f <hidden_file>",
    "payload": {
        "severity": "low",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["Backdoor installation", "Malware persistence", "Evidence concealment"],
        "TTP": ["T1564.001"],
        "files_checked": ["/"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "note": "Administrator must manually search for and review hidden files. Use: find / -xdev -name '.*' 2>/dev/null"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "note": "Administrator must determine which hidden files are unnecessary or suspicious and remove them manually."
        }
    ]
}
EOF
}

main() {
    init_path
    detect
    write_json
    log_info "Log:    $LOG_FILE"
    log_info "Result: $JSON_FILE"
}

main
