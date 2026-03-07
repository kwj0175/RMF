#!/bin/bash
# U-36: 웹서비스 웹 프로세스 권한 제한

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-36.log"
JSON_FILE="$DIR/results/U-36.json"
BACKUP_DIR="$DIR/backup/U-36"

CONF="/etc/apache2/apache2.conf"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_APACHE_ACTIVE="no"
BF_RUNNING_USER="N/A"
BF_CONFIG_USER="N/A"
AF_APACHE_ACTIVE="no"
AF_RUNNING_USER="N/A"
AF_CONFIG_USER="N/A"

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

# Apache 활성 여부 및 프로세스/설정 사용자 점검
# 인자: _active_var _running_var _config_var
check_apache_user() {
    local -n _active="$1"
    local -n _running="$2"
    local -n _config="$3"

    _active="no"
    _running="N/A"
    _config="N/A"

    # Apache 활성 여부
    if ps -ef | grep -E "\b(apache2|httpd)\b" | grep -v grep > /dev/null 2>&1 || \
       { command -v systemctl > /dev/null 2>&1 && \
         { systemctl is-active apache2.service 2>/dev/null | grep -Eq "^(active|activating)" || \
           systemctl is-active httpd.service 2>/dev/null | grep -Eq "^(active|activating)"; }; }; then
        _active="yes"
    fi

    [ "$_active" = "no" ] && return

    # 실행 중인 worker 프로세스의 사용자 확인 (non-root 프로세스가 있으면 정상)
    local ruser
    ruser=$(ps -ef | grep -E "\b(apache2|httpd)\b" | grep -v grep | grep -v "^root " | awk '{print $1}' | sort -u | head -1)
    [ -z "$ruser" ] && ruser="root"
    _running="$ruser"

    # 설정 파일의 User 지시어 확인
    if [ -f "$CONF" ]; then
        local cuser
        cuser=$(grep -iE "^\s*User\s+" "$CONF" | grep -v "^\s*#" | awk '{print $2}' | head -1)
        _config="${cuser:-N/A}"
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-36] Web Service Web Process Restriction"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target: $CONF"

    check_apache_user BF_APACHE_ACTIVE BF_RUNNING_USER BF_CONFIG_USER

    if [ "$BF_APACHE_ACTIVE" = "yes" ]; then
        log_info "Apache active         : $BF_APACHE_ACTIVE"
        log_info "Running user          : $BF_RUNNING_USER"
        log_info "Config User directive : $BF_CONFIG_USER"

        if [ "$BF_RUNNING_USER" = "root" ] || [ "$BF_CONFIG_USER" = "root" ]; then
            DETECT_STATUS="FAIL"
        fi
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "Apache is running as root or configured to run as root."
    else
        log_ok "Detect status: PASS"
        if [ "$BF_APACHE_ACTIVE" = "yes" ]; then
            log_ok "Apache is running as non-root user ($BF_RUNNING_USER)."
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
        AF_RUNNING_USER="$BF_RUNNING_USER"
        AF_CONFIG_USER="$BF_CONFIG_USER"
        return
    fi

    log "\n===================== Remediate Result ======================"

    if [ -f "$CONF" ]; then
        backup "$CONF"
        sed -i -E 's/^(\s*User\s+)root(\s*.*)?$/\1www-data/' "$CONF"
        sed -i -E 's/^(\s*Group\s+)root(\s*.*)?$/\1www-data/' "$CONF"
        log_patched "Set User/Group to www-data in $CONF"
    else
        log_error "$CONF not found. Cannot apply remediation."
    fi

    log_info "NOTE: Restart Apache to apply changes: systemctl restart apache2"

    # 조치 후 재검증 (config 기반)
    check_apache_user AF_APACHE_ACTIVE AF_RUNNING_USER AF_CONFIG_USER

    # 재검증은 config 파일 기준 (서비스 재시작 전이므로 running user는 변경되지 않음)
    if [ "$AF_CONFIG_USER" != "root" ] && [ "$AF_CONFIG_USER" != "N/A" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "Config User directive changed to '$AF_CONFIG_USER'."
        log_info "Restart Apache to apply the runtime change."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "Config User directive is still '$AF_CONFIG_USER'."
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6"],
    "check_target": "Web service web process privilege restriction (Apache User/Group directive)",
    "discussion": "Good: Apache is not running, or child processes run as a non-privileged user.\\nVulnerable: Apache daemon runs as root, enabling full system compromise if exploited.",
    "check_content": "ps -ef | grep apache2\\ngrep -iE '^\\\\s*User' /etc/apache2/apache2.conf",
    "fix_text": "Set 'User www-data' and 'Group www-data' in $CONF, then restart apache2.",
    "payload": {
        "severity": "high",
        "port": [80, 443],
        "service": ["apache2", "httpd"],
        "protocol": ["TCP"],
        "threat": ["Privilege escalation via web process running as root"],
        "TTP": ["T1068"],
        "files_checked": ["$CONF"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "apache_active": "$BF_APACHE_ACTIVE",
            "running_user": "$BF_RUNNING_USER",
            "config_user": "$BF_CONFIG_USER"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "apache_active": "$AF_APACHE_ACTIVE",
            "running_user": "$AF_RUNNING_USER",
            "config_user": "$AF_CONFIG_USER"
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
