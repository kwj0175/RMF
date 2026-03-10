#!/bin/bash
# U-52: 동일한 UID 금지 — 탐지 전용 (UID 변경은 관리자 직접 수행 필요)

TIMESTAMP="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_FILE="$DIR/logs/U-52.log"
JSON_FILE="$DIR/results/U-52.json"

FILE_PASSWD="/etc/passwd"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="SKIPPED"

CURRENT_UID_DUP="UNKNOWN"
CURRENT_DUP_UIDS="UNKNOWN"        # 중복된 UID 목록 (콤마 구분)
CURRENT_DUP_UID_USERS="UNKNOWN"   # UID별 공유 계정 목록 (출력용)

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
log_error()    { echo -e "\033[31m\033[1m[ERROR] $*\033[0m";    log_file "[ERROR] $*"; }

# ==============================================================================

detect() {
    log "============================================================="
    log "\t\t[U-52] Prohibit Duplicate UIDs"
    log "============================================================="
    log_info "Time: $TIMESTAMP"
    log_info "Assessment file: $FILE_PASSWD"

    if [ ! -r "$FILE_PASSWD" ]; then
        log_error "$FILE_PASSWD does not exist or is not readable."
        DETECT_STATUS="FAIL"
        CURRENT_UID_DUP="UNKNOWN"
        CURRENT_DUP_UIDS="UNKNOWN"
        CURRENT_DUP_UID_USERS="UNKNOWN"
        log "\n======================= Detect Result ======================="
        log_error "Detect Status: $DETECT_STATUS"
        log_error "UID Duplicated: $CURRENT_UID_DUP"
        log "=============================================================\n"
        return
    fi

    # 중복 UID 탐지 (3번째 필드 기준)
    DUPLICATE_UIDS=$(awk -F: 'NF > 0 {print $3}' "$FILE_PASSWD" | sort -n | uniq -d)

    if [ -z "$DUPLICATE_UIDS" ]; then
        DETECT_STATUS="PASS"
        CURRENT_UID_DUP="NO"
        CURRENT_DUP_UIDS="NONE"
        CURRENT_DUP_UID_USERS="NONE"
        log "\n======================= Detect Result ======================="
        log_ok "Detect Status: $DETECT_STATUS"
        log_ok "UID Duplicated: $CURRENT_UID_DUP"
        log_ok "Duplicate UIDs: $CURRENT_DUP_UIDS"
        log "=============================================================\n"
        return
    fi

    # 중복 UID 존재 — 상세 출력
    DETECT_STATUS="FAIL"
    CURRENT_UID_DUP="YES"
    CURRENT_DUP_UIDS=$(echo "$DUPLICATE_UIDS" | paste -sd ',')

    local detail_lines=()
    log "\n==================== Duplicate UID Details =================="
    for uid in $DUPLICATE_UIDS; do
        local users
        users=$(awk -F: -v u="$uid" '$3 == u {print $1}' "$FILE_PASSWD" | paste -sd ',')
        log_detected "UID $uid  →  shared by: $users"
        detail_lines+=("UID=${uid}:USERS=${users}")
    done
    CURRENT_DUP_UID_USERS=$(IFS=';'; echo "${detail_lines[*]}")

    log "\n================== Administrator Checklist =================="
    log_info "Assign a new unique UID to each duplicate account:"
    log_info "  # usermod -u <new_UID> <username>"

    log "\n======================= Detect Result ======================="
    log_detected "Detect Status: $DETECT_STATUS"
    log_detected "UID Duplicated: $CURRENT_UID_DUP"
    log_detected "Duplicate UIDs: $CURRENT_DUP_UIDS"
    log "=============================================================\n"
}

write_json() {
cat > "$JSON_FILE" <<EOF
{
    "date": "$TIMESTAMP",
    "control_family": ["AC-6"],
    "check_target": "Prohibit duplicate UIDs in /etc/passwd",
    "discussion": "Good: No user accounts share the same UID.\nVulnerable: Two or more user accounts are configured with the same UID, making audit trails unreliable.",
    "check_content": "awk -F: '{print \$1, \$3}' /etc/passwd | sort -k2 -n",
    "fix_text": "Assign a new unique UID to each duplicate account:\n  # usermod -u <new_UID> <username>",
    "payload": {
        "severity": "medium",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["System User Recognition Issue", "Audit Trail Issue", "Redundant Permission"],
        "TTP": ["T1078", "T1036", "T1087.001"],
        "files_checked": ["$FILE_PASSWD"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "uid_duplicated": "$CURRENT_UID_DUP",
            "duplicate_uids": "$CURRENT_DUP_UIDS",
            "duplicate_uid_users": "$CURRENT_DUP_UID_USERS"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS"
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
