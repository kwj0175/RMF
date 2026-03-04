#!/bin/bash
# U-59: 숨겨진 파일 및 디렉터리 검색 및 제거

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_FILE="$DIR/logs/U-59.log"
JSON_FILE="$DIR/results/U-59.json"

HIDDEN_FILES=()
HIDDEN_COUNT=0

DETECT_STATUS="SKIPPED"
REMEDIATE_STATUS="SKIPPED"

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log()          { echo -e "$*"; log_file "$*"; }
log_info()     { echo -e "\033[37m[INFO] $*\033[0m";           log_file "[INFO] $*"; }
log_ok()       { echo -e "\033[32m\033[1m[OK] $*\033[0m";      log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_error()    { echo -e "\033[31m\033[1m[ERROR] $*\033[0m";   log_file "[ERROR] $*"; }

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")"
    if [ "$(id -u)" -ne 0 ]; then
        log_error "Root privileges are required."
        exit 1
    fi
}

detect() {
    log "============================================================="
    log "    [U-59] Hidden Files and Directories Search               "
    log "============================================================="
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    log_info "assessment target: /"
    log_info "Scanning for hidden files (this may take a moment)..."

    mapfile -t HIDDEN_FILES < <(
        find / -xdev \
            \( -path "$DIR/logs" -o -path "$DIR/results" \) -prune \
            -o -type f -name ".*" -print 2>/dev/null \
        | grep -vE '^(/proc|/sys|/dev|/run)' \
        | sort || true
    )

    HIDDEN_COUNT="${#HIDDEN_FILES[@]}"

    log ""
    log "====================== Detect Result ========================"
    log_info "Detect status: SKIPPED (administrator review required)"
    log_info "Hidden files found: $HIDDEN_COUNT"
    log_info "--- Found files (review each for necessity) ---"
    if [ "$HIDDEN_COUNT" -gt 0 ]; then
        printf '%s\n' "${HIDDEN_FILES[@]}" | while IFS= read -r f; do
            log_detected "  $f"
        done
    else
        log_ok "No hidden files found."
    fi
    log_info "--- End of list ---"
    log_info "Please review the log file and remove unnecessary or suspicious files manually."
    log_info "Dashboard: check items with status SKIPPED for administrator action."
    log "============================================================="
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["SI-3", "CM-6"],
    "check_target": "Hidden files and directories search and removal",
    "discussion": "Compliant: No unnecessary or suspicious hidden files exist. Vulnerable: Unnecessary or suspicious hidden files are present and left unaddressed.",
    "check_content": "Search for hidden files (names starting with '.') across the filesystem\n# find / -xdev -type f -name '.*' 2>/dev/null",
    "fix_text": "Administrator must manually review the log file and remove unnecessary or suspicious hidden files.\n# rm -f <hidden_file>",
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
            "note": "Administrator review required. Hidden files found: $HIDDEN_COUNT. Check the log file for the full list."
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "note": "Manual remediation required. Administrator must determine which hidden files are unnecessary or suspicious and remove them."
        }
    ]
}
EOF
    log ""
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
}

main() {
    init_path
    detect
    write_json
}

main
