#!/bin/bash
# U-46: 패스워드 최소 길이 설정

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-46.log"
JSON_FILE="$DIR/results/U-46.json"
BACKUP_DIR="$DIR/backup/U-46"

LOGIN_CONF="/etc/login.defs"
MIN_LEN_REQUIRED=8

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_PASS_MIN_LEN="N/A"
AF_PASS_MIN_LEN="N/A"

# ==============================================================================

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
    if [ "$(id -u)" -ne 0 ]; then
        log_error "Root privileges are required."
        exit 1
    fi
}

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
log_backup()   { echo -e "\033[37m[BACKUP] $*\033[0m";         log_file "[BACKUP] $*"; }
log_patched()  { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup() {
    local src="$1"
    if [ ! -e "$src" ]; then
        return
    fi

    local ts base name backup_path
    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    backup_path="$BACKUP_DIR/$name"

    cp -p -- "$src" "$backup_path"
    log_backup "$src -> $backup_path"
    BACKUP_MADE="yes"
}

# ==============================================================================
# /etc/login.defs에서 PASS_MIN_LEN 값 반환
# 설정 없으면 "0" 반환
# ==============================================================================

get_pass_min_len() {
    [ ! -f "$LOGIN_CONF" ] && echo "0" && return

    local val
    val=$(grep -E "^[[:space:]]*PASS_MIN_LEN[[:space:]]+" "$LOGIN_CONF" 2>/dev/null \
          | awk '{print $2}' | tail -n1 | grep -E '^[0-9]+$')
    echo "${val:-0}"
}

# ==============================================================================

detect() {
    log "============================================================="
    log "\t\t[U-46] Minimum Password Length"
    log "============================================================="
    log_info "Time: $TS"
    log_info "File: $LOGIN_CONF"

    if [ ! -f "$LOGIN_CONF" ]; then
        log_error "$LOGIN_CONF not found."
        DETECT_STATUS="FAIL"
        BF_PASS_MIN_LEN="0"
        log "\n======================= Detect Result ======================="
        log_detected "Detect status: FAIL"
        log_detected "PASS_MIN_LEN not configured (file missing)."
        log "=============================================================\n"
        return
    fi

    BF_PASS_MIN_LEN=$(get_pass_min_len)
    log_info "PASS_MIN_LEN: $BF_PASS_MIN_LEN"

    log "\n======================= Detect Result ======================="
    if [ "$BF_PASS_MIN_LEN" -lt "$MIN_LEN_REQUIRED" ]; then
        DETECT_STATUS="FAIL"
        log_detected "Detect status: FAIL"
        log_detected "PASS_MIN_LEN=$BF_PASS_MIN_LEN (required: >= $MIN_LEN_REQUIRED)"
    else
        DETECT_STATUS="PASS"
        log_ok "Detect status: PASS"
        log_ok "PASS_MIN_LEN=$BF_PASS_MIN_LEN (>= $MIN_LEN_REQUIRED)"
    fi
    log "=============================================================\n"
}

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        AF_PASS_MIN_LEN="$BF_PASS_MIN_LEN"
        return
    fi

    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then
        DO_REMEDIATE="yes"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then
        DO_REMEDIATE="no"
    else
        read -rp "Proceed with remediation? (Y/n): " answer
        case "$answer" in
            [Yy]|"") DO_REMEDIATE="yes" ;;
            [Nn])    DO_REMEDIATE="no"  ;;
            *)       DO_REMEDIATE="no"  ;;
        esac
    fi

    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

    if [ "$DO_REMEDIATE" = "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"
        AF_PASS_MIN_LEN="$BF_PASS_MIN_LEN"
        return
    fi

    log "\n===================== Remediate Result ======================"

    backup "$LOGIN_CONF"

    if grep -qE "^[[:space:]]*PASS_MIN_LEN[[:space:]]+" "$LOGIN_CONF" 2>/dev/null; then
        # 기존 설정 수정 (주석 라인 제외)
        sed -i '/^[[:space:]]*#/!s/^\([[:space:]]*PASS_MIN_LEN[[:space:]]\+\)[0-9]\+/\1'"$MIN_LEN_REQUIRED"'/' "$LOGIN_CONF"
        log_patched "Modified PASS_MIN_LEN to $MIN_LEN_REQUIRED in $LOGIN_CONF"
    else
        # 설정 없으면 추가
        echo "PASS_MIN_LEN $MIN_LEN_REQUIRED" >> "$LOGIN_CONF"
        log_patched "Added PASS_MIN_LEN $MIN_LEN_REQUIRED to $LOGIN_CONF"
    fi

    # 조치 후 재검증
    AF_PASS_MIN_LEN=$(get_pass_min_len)
    log_info "PASS_MIN_LEN after remediation: $AF_PASS_MIN_LEN"

    if [ "$AF_PASS_MIN_LEN" -ge "$MIN_LEN_REQUIRED" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "PASS_MIN_LEN=$AF_PASS_MIN_LEN"
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "PASS_MIN_LEN=$AF_PASS_MIN_LEN (still < $MIN_LEN_REQUIRED)"
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["IA-5"],
    "check_target": "Minimum password length setting in /etc/login.defs",
    "discussion": "Good: PASS_MIN_LEN is set to $MIN_LEN_REQUIRED or higher.\\nVulnerable: PASS_MIN_LEN is less than $MIN_LEN_REQUIRED or not configured.",
    "check_content": "grep 'PASS_MIN_LEN' /etc/login.defs",
    "fix_text": "Edit /etc/login.defs:\\n  (Before) PASS_MIN_LEN $BF_PASS_MIN_LEN\\n  (After)  PASS_MIN_LEN $MIN_LEN_REQUIRED",
    "payload": {
        "severity": "medium",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["Brute-force or guessing of weak passwords"],
        "TTP": ["T1110.001", "T1110.003"],
        "files_checked": ["$LOGIN_CONF"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "pass_min_len": $BF_PASS_MIN_LEN
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "pass_min_len": $AF_PASS_MIN_LEN
        }
    ]
}
EOF
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ "$BACKUP_MADE" = "yes" ]; then
        log_info "$BACKUP_DIR"
    fi
}

main() {
    init_path
    detect
    remediate
    write_json
}

main
