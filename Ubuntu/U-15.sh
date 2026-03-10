#!/bin/bash

# -------------------------------------------------------------------------
# 사용 변수/경로 지정
# -------------------------------------------------------------------------
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_FILE="$DIR/logs/U-15.log"
JSON_FILE="$DIR/results/U-15.json"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="SKIPPED"
BF_ITEMS=()
BF_FOUND_COUNT=0
BF_DETAILS="NONE"

# -------------------------------------------------------------------------
# 초기 경로 및 로그 함수
# -------------------------------------------------------------------------
init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")"
}

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }
log_info() { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
log_ok() { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }

# -------------------------------------------------------------------------
# 점검 로직
# -------------------------------------------------------------------------
detect() {
    log "========================================================================"
    log "                  [U-15] Linux Security Assessment"
    log "========================================================================"
    log_info "$TS"
    log_info "assessment target: World-Writable Files (find / -xdev)"

    mapfile -t BF_ITEMS < <(
        find / -xdev \( -path "$DIR/logs" -o -path "$DIR/results" \) -prune \
            -o -type f -perm -2 -print 2>/dev/null \
        | grep -vE '(/proc|/sys|/dev|/run|/var/lib/docker)' || true
    )

    BF_FOUND_COUNT="${#BF_ITEMS[@]}"
    local details=""
    for f in "${BF_ITEMS[@]}"; do
        details="${details}${f} "
    done
    BF_DETAILS="${details% }"

    log "========================== Detect Result =========================="
    if [ "$BF_FOUND_COUNT" -eq 0 ]; then
        DETECT_STATUS="PASS"
        log_ok "Detect Status: PASS"
        log_ok "world_writable_files: NONE"
    else
        DETECT_STATUS="FAIL"
        log_detected "Detect Status: FAIL"
        log_detected "found_count: $BF_FOUND_COUNT"
        for f in "${BF_ITEMS[@]}"; do
            log_detected "  $f"
        done
        log_info "Action required: Review each file and either remove it if unnecessary,"
        log_info "or remove world-writable permission with: chmod o-w <file>"
    fi
}

# -------------------------------------------------------------------------
# 결과 저장 (JSON)
# -------------------------------------------------------------------------
build_json_file_list() {
    local out="["
    local first=1
    for f in "${BF_ITEMS[@]}"; do
        [ "$first" -eq 1 ] && first=0 || out="${out},"
        out="${out}\"${f}\""
    done
    out="${out}]"
    printf '%s' "$out"
}

write_json() {
    local file_list
    file_list="$(build_json_file_list)"

    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6"],
    "check_target": "World-writable file inspection",
    "discussion": "Good: No world-writable files exist, or each file's setting reason has been confirmed.\\nVulnerable: World-writable files exist without confirmed reason, allowing unauthorized modification.",
    "check_content": "find / -xdev -type f -perm -2 2>/dev/null",
    "fix_text": "For each detected file, the administrator must:\\n  1) If unnecessary: rm <file>\\n  2) If intentional but writable: chmod o-w <file>\\n(Auto-remediation is not applied — administrator judgment required)",
    "payload": {
        "severity": "high",
        "port": [],
        "service": ["File System"],
        "protocol": [],
        "threat": ["Unauthorized modification", "Malicious code injection"],
        "TTP": ["T1543", "T1210"],
        "files_checked": ["All local files on root filesystem (find / -xdev)"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "found_count": $BF_FOUND_COUNT,
            "world_writable_files": $file_list
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "note": "Manual review required. Remove file or run: chmod o-w <file>"
        }
    ]
}
EOF
}

# -------------------------------------------------------------------------
# 메인 로직
# -------------------------------------------------------------------------
main() {
    init_path
    detect
    write_json

    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
}

main
