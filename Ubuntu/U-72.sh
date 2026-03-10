#!/bin/bash
# U-72: 정책에 따른 시스템 로깅 설정

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-72.log"
JSON_FILE="$DIR/results/U-72.json"
BACKUP_DIR="$DIR/backup/U-72"

RSYSLOG_MAIN="/etc/rsyslog.conf"
RSYSLOG_D="/etc/rsyslog.d"
AUTH_LOG_FILE="/var/log/auth.log"
CRON_LOG_FILE="/var/log/cron.log"

BACKUP_FILE=""
ALL_CONF_FILES=()
CHECKED_FILES_STR=""

RSYSLOG_ACTIVE="no"
AUTH_FOUND="no"
CRON_FOUND="no"

BF_rsyslog_active="no"
BF_auth_configured="no"
BF_cron_configured="no"
AF_auth_configured="no"
AF_cron_configured="no"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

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
    local ts base name
    mkdir -p "$BACKUP_DIR"
    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    BACKUP_FILE="$BACKUP_DIR/$name"
    if [ -f "$src" ]; then
        cp -p -- "$src" "$BACKUP_FILE"
        log_backup "$src -> $name"
    else
        log_backup "$src no backup"
    fi
}

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
}

detect() {
    log "================================================================"
    log "     [U-72] System Logging Policy Configuration Check          "
    log "================================================================"
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    log ""

    # rsyslog 서비스 활성 여부 확인
    if systemctl is-active --quiet rsyslog 2>/dev/null; then
        RSYSLOG_ACTIVE="yes"
        BF_rsyslog_active="yes"
    fi

    # rsyslog 비활성이면 PASS
    if [ "$RSYSLOG_ACTIVE" = "no" ]; then
        DETECT_STATUS="PASS"
        BF_auth_configured="N/A"
        BF_cron_configured="N/A"
        log "========================= Detect Result ========================="
        log_ok "Detect status: PASS (rsyslog not active)"
        log_ok "BF_rsyslog_active: $BF_rsyslog_active"
        log "================================================================="
        return 0
    fi

    # 검사 대상 파일 수집: /etc/rsyslog.conf + /etc/rsyslog.d/*.conf
    [ -f "$RSYSLOG_MAIN" ] && ALL_CONF_FILES+=("$RSYSLOG_MAIN")
    for f in "$RSYSLOG_D"/*.conf; do
        [ -f "$f" ] && ALL_CONF_FILES+=("$f")
    done

    CHECKED_FILES_STR=$(IFS=,; printf '%s' "${ALL_CONF_FILES[*]}")
    log_info "assessment files: $CHECKED_FILES_STR"

    if [ "${#ALL_CONF_FILES[@]}" -eq 0 ]; then
        DETECT_STATUS="PASS"
        BF_auth_configured="N/A"
        BF_cron_configured="N/A"
        log "========================= Detect Result ========================="
        log_ok "Detect status: PASS (no rsyslog config files found)"
        log "================================================================="
        return 0
    fi

    # auth/authpriv.* 설정 확인 (전체 conf 합산)
    if grep -hEv '^[[:space:]]*#' "${ALL_CONF_FILES[@]}" \
        | grep -Eq "^[[:space:]]*(auth,authpriv\.\*|authpriv\.\*)[[:space:]]+"; then
        AUTH_FOUND="yes"
        BF_auth_configured="yes"
    else
        BF_auth_configured="no"
    fi

    # cron.* 설정 확인 (전체 conf 합산)
    if grep -hEv '^[[:space:]]*#' "${ALL_CONF_FILES[@]}" \
        | grep -Eq "^[[:space:]]*cron\.\*[[:space:]]+"; then
        CRON_FOUND="yes"
        BF_cron_configured="yes"
    else
        BF_cron_configured="no"
    fi

    if [ "$AUTH_FOUND" = "yes" ] && [ "$CRON_FOUND" = "yes" ]; then
        DETECT_STATUS="PASS"
    else
        DETECT_STATUS="FAIL"
    fi

    log "========================= Detect Result ========================="
    if [ "$DETECT_STATUS" = "PASS" ]; then
        log_ok "Detect status: PASS"
        log_ok "BF_rsyslog_active: $BF_rsyslog_active"
        log_ok "BF_auth_configured: $BF_auth_configured"
        log_ok "BF_cron_configured: $BF_cron_configured"
    else
        log_detected "Detect status: FAIL"
        log_detected "BF_rsyslog_active: $BF_rsyslog_active"
        log_detected "BF_auth_configured: $BF_auth_configured"
        log_detected "BF_cron_configured: $BF_cron_configured"
    fi
    log "================================================================="
}

remediate() {
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then
        DO_REMEDIATE="yes"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then
        DO_REMEDIATE="no"
    else
        read -rp "Proceed with remediation? (Y/n): " answer
        case "$answer" in
            [Yy]|"") DO_REMEDIATE="yes" ;;
            [Nn])    DO_REMEDIATE="no"  ;;
            *)       DO_REMEDIATE="no" ;;
        esac
    fi

    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

    if [ "$DO_REMEDIATE" = "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"
        AF_auth_configured="$BF_auth_configured"
        AF_cron_configured="$BF_cron_configured"
        return
    fi

    backup "$RSYSLOG_MAIN"

    # auth,authpriv.* 누락 시 추가
    if [ "$AUTH_FOUND" = "no" ]; then
        echo "auth,authpriv.* $AUTH_LOG_FILE" >> "$RSYSLOG_MAIN"
        log_patched "Added 'auth,authpriv.* $AUTH_LOG_FILE' to $RSYSLOG_MAIN"
    fi

    # cron.* 누락 시 추가
    if [ "$CRON_FOUND" = "no" ]; then
        echo "cron.* $CRON_LOG_FILE" >> "$RSYSLOG_MAIN"
        log_patched "Added 'cron.* $CRON_LOG_FILE' to $RSYSLOG_MAIN"
    fi

    # rsyslog 재시작
    if systemctl restart rsyslog 2>/dev/null; then
        log_patched "rsyslog restarted successfully"
    else
        log_error "rsyslog restart failed — manual restart required"
    fi

    # 조치 후 재검증 (전체 conf 재수집)
    local -a af_files=()
    [ -f "$RSYSLOG_MAIN" ] && af_files+=("$RSYSLOG_MAIN")
    for f in "$RSYSLOG_D"/*.conf; do
        [ -f "$f" ] && af_files+=("$f")
    done

    if grep -hEv '^[[:space:]]*#' "${af_files[@]}" \
        | grep -Eq "^[[:space:]]*(auth,authpriv\.\*|authpriv\.\*)[[:space:]]+"; then
        AF_auth_configured="yes"
    else
        AF_auth_configured="no"
    fi

    if grep -hEv '^[[:space:]]*#' "${af_files[@]}" \
        | grep -Eq "^[[:space:]]*cron\.\*[[:space:]]+"; then
        AF_cron_configured="yes"
    else
        AF_cron_configured="no"
    fi

    if [ "$AF_auth_configured" = "yes" ] && [ "$AF_cron_configured" = "yes" ]; then
        REMEDIATE_STATUS="PASS"
    else
        REMEDIATE_STATUS="FAIL"
    fi

    log ""
    log "====================== Remediate Result ========================="
    if [ "$REMEDIATE_STATUS" = "PASS" ]; then
        log_ok "Remediate status: PASS"
        log_ok "AF_auth_configured: $AF_auth_configured"
        log_ok "AF_cron_configured: $AF_cron_configured"
    else
        log_detected "Remediate status: FAIL"
        log_detected "AF_auth_configured: $AF_auth_configured"
        log_detected "AF_cron_configured: $AF_cron_configured"
    fi
    log "=================================================================="
}

write_json() {
    local files_json="["
    local _first=true
    for _f in "${ALL_CONF_FILES[@]}"; do
        if [ "$_first" = "true" ]; then
            files_json+="\"$_f\""
            _first=false
        else
            files_json+=",\"$_f\""
        fi
    done
    files_json+="]"

    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AU-12"],
    "check_target": "System logging policy configuration",
    "discussion": "Compliant: Logging policy is configured and logs are collected per security policy. Vulnerable: Logging policy is not established or critical log sources (auth, cron) are not configured.",
    "check_content": "Verify auth/authpriv and cron logging directives exist in rsyslog config files\n# grep -hE 'auth|cron' /etc/rsyslog.conf /etc/rsyslog.d/*.conf",
    "fix_text": "Add missing logging directives to \$RSYSLOG_MAIN and restart rsyslog\n# echo 'auth,authpriv.* $AUTH_LOG_FILE' >> \$RSYSLOG_MAIN\n# echo 'cron.* $CRON_LOG_FILE' >> \$RSYSLOG_MAIN\n# systemctl restart rsyslog",
    "payload": {
        "severity": "low",
        "port": [],
        "service": ["rsyslog"],
        "protocol": [],
        "threat": ["Forensic evidence loss", "Inability to perform root cause analysis of security incidents"],
        "TTP": ["T1070.001", "T1562.008"],
        "files_checked": $files_json
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "BF_rsyslog_active": "$BF_rsyslog_active",
            "BF_auth_configured": "$BF_auth_configured",
            "BF_cron_configured": "$BF_cron_configured"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "AF_auth_configured": "$AF_auth_configured",
            "AF_cron_configured": "$AF_cron_configured"
        }
    ]
}
EOF
    log ""
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ -n "$BACKUP_FILE" ]; then log_info "$BACKUP_FILE"; else log_info "$BACKUP_DIR no backup"; fi
}

main() {
    init_path
    detect
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        remediate
    else
        REMEDIATE_STATUS="SKIPPED"
        AF_auth_configured="$BF_auth_configured"
        AF_cron_configured="$BF_cron_configured"
    fi
    write_json
}

main
