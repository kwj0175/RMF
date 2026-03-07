#!/bin/bash
# U-40: 웹서비스 파일 업로드 및 다운로드 용량 제한

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-40.log"
JSON_FILE="$DIR/results/U-40.json"
BACKUP_DIR="$DIR/backup/U-40"

CONF_DIR="/etc/apache2"
CONF="$CONF_DIR/apache2.conf"
LIMIT_VALUE="5242880"   # 5MB

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_APACHE_ACTIVE="no"
BF_LIMIT="N/A"
AF_APACHE_ACTIVE="no"
AF_LIMIT="N/A"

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

# Apache 활성 여부 및 LimitRequestBody 설정 점검
# 인자: _active_var _limit_var
# _limit_var: 설정된 값(숫자 문자열), "0"=미설정 또는 0, "N/A"=Apache 미실행
check_apache_limit() {
    local -n _active="$1"
    local -n _limit="$2"

    _active="no"
    _limit="N/A"

    # Apache 활성 여부
    if ps -ef | grep -E "\b(apache2|httpd)\b" | grep -v grep > /dev/null 2>&1 || \
       { command -v systemctl > /dev/null 2>&1 && \
         { systemctl is-active apache2.service 2>/dev/null | grep -Eq "^(active|activating)" || \
           systemctl is-active httpd.service 2>/dev/null | grep -Eq "^(active|activating)"; }; }; then
        _active="yes"
    fi

    [ "$_active" = "no" ] && return

    _limit="0"

    if [ -f "$CONF" ]; then
        local val
        val=$(grep -iE "^\s*LimitRequestBody\s+" "$CONF" | grep -v "^\s*#" | awk '{print $2}' | head -1)
        if [ -n "$val" ] && [ "$val" -gt 0 ] 2>/dev/null; then
            _limit="$val"
        fi
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-40] Web Service File Upload/Download Size Limit"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target: $CONF"

    check_apache_limit BF_APACHE_ACTIVE BF_LIMIT

    if [ "$BF_APACHE_ACTIVE" = "yes" ]; then
        log_info "LimitRequestBody : $BF_LIMIT"
        if [ "$BF_LIMIT" = "0" ]; then
            DETECT_STATUS="FAIL"
        fi
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "LimitRequestBody is not set or set to 0 (unlimited)."
    else
        log_ok "Detect status: PASS"
        if [ "$BF_APACHE_ACTIVE" = "yes" ]; then
            log_ok "LimitRequestBody is set to $BF_LIMIT bytes."
        else
            log_ok "Apache service is not running."
        fi
    fi
    log "=============================================================\n"
}

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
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
        AF_APACHE_ACTIVE="$BF_APACHE_ACTIVE"
        AF_LIMIT="$BF_LIMIT"
        return
    fi

    log "\n===================== Remediate Result ======================"

    if [ ! -f "$CONF" ]; then
        log_error "$CONF not found. Cannot apply remediation."
        REMEDIATE_STATUS="FAIL"
        return
    fi

    backup "$CONF"

    # 기존 LimitRequestBody 제거 후 새 값 추가
    sed -i '/^\s*LimitRequestBody/Id' "$CONF"
    echo "LimitRequestBody $LIMIT_VALUE" >> "$CONF"
    log_patched "Set LimitRequestBody to $LIMIT_VALUE in $CONF"

    log_info "NOTE: Restart Apache to apply changes: systemctl restart apache2"

    # 조치 후 재검증
    check_apache_limit AF_APACHE_ACTIVE AF_LIMIT

    if [ "$AF_LIMIT" != "0" ] && [ "$AF_LIMIT" != "N/A" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "LimitRequestBody set to $AF_LIMIT bytes."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "LimitRequestBody still not configured."
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["SC-5", "AC-4"],
    "check_target": "Web service file upload/download size limit (LimitRequestBody directive)",
    "discussion": "Good: Apache is not running, or LimitRequestBody is set to a non-zero value.\\nVulnerable: LimitRequestBody is 0 or not set, allowing unlimited uploads that may cause DoS.",
    "check_content": "grep -i 'LimitRequestBody' /etc/apache2/apache2.conf",
    "fix_text": "Add 'LimitRequestBody 5242880' (5MB) to $CONF, then restart apache2.",
    "payload": {
        "severity": "medium",
        "port": [80, 443],
        "service": ["apache2", "httpd"],
        "protocol": ["TCP"],
        "threat": ["Denial of Service via unlimited file upload"],
        "TTP": ["T1499"],
        "files_checked": ["$CONF"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "apache_active": "$BF_APACHE_ACTIVE",
            "limit_request_body": "$BF_LIMIT"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "apache_active": "$AF_APACHE_ACTIVE",
            "limit_request_body": "$AF_LIMIT"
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
