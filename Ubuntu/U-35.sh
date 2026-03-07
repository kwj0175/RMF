#!/bin/bash
# U-35: 웹서비스 디렉토리 리스팅 제거

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-35.log"
JSON_FILE="$DIR/results/U-35.json"
BACKUP_DIR="$DIR/backup/U-35"

CONF_DIR="/etc/apache2"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_APACHE_ACTIVE="no"
BF_INDEXES_ENABLED="no"
AF_APACHE_ACTIVE="no"
AF_INDEXES_ENABLED="no"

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

# Apache Indexes 옵션 활성화 여부 점검
# 인자: _active_var _indexes_var
# _indexes_var: "yes" = Indexes 활성화된 파일 존재, "no" = 없음, "N/A" = Apache 미실행
check_apache_indexes() {
    local -n _active="$1"
    local -n _indexes="$2"

    _active="no"
    _indexes="N/A"

    # Apache 활성 여부
    if ps -ef | grep -E "\b(apache2|httpd)\b" | grep -v grep > /dev/null 2>&1 || \
       { command -v systemctl > /dev/null 2>&1 && \
         { systemctl is-active apache2.service 2>/dev/null | grep -Eq "^(active|activating)" || \
           systemctl is-active httpd.service 2>/dev/null | grep -Eq "^(active|activating)"; }; }; then
        _active="yes"
    fi

    [ "$_active" = "no" ] && return

    _indexes="no"

    # Options 줄에서 -Indexes(비활성)가 아닌 Indexes(활성)가 있는지 검사
    # grep -rI: 바이너리 파일 제외, 주석 줄 제외
    if grep -rIE "^\s*Options[^#]*[^-]Indexes" "$CONF_DIR" 2>/dev/null | grep -qv "^\s*#"; then
        _indexes="yes"
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-35] Web Service Directory Listing Removal"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target: $CONF_DIR (recursive)"

    check_apache_indexes BF_APACHE_ACTIVE BF_INDEXES_ENABLED

    if [ "$BF_APACHE_ACTIVE" = "yes" ] && [ "$BF_INDEXES_ENABLED" = "yes" ]; then
        DETECT_STATUS="FAIL"
        local vuln_files
        vuln_files=$(grep -rIlE "^\s*Options[^#]*[^-]Indexes" "$CONF_DIR" 2>/dev/null)
        for f in $vuln_files; do
            log_detected "Indexes enabled in: $f"
        done
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "Directory listing (Indexes) is enabled and must be removed."
    else
        log_ok "Detect status: PASS"
        if [ "$BF_APACHE_ACTIVE" = "yes" ]; then
            log_ok "Directory listing is disabled across all configs."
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
        AF_INDEXES_ENABLED="$BF_INDEXES_ENABLED"
        return
    fi

    log "\n===================== Remediate Result ======================"

    local target_files
    target_files=$(grep -rIlE "^\s*Options[^#]*[^-]Indexes" "$CONF_DIR" 2>/dev/null)

    for target in $target_files; do
        [ -f "$target" ] || continue
        backup "$target"
        # -Indexes는 건드리지 않고, +Indexes 또는 Indexes만 제거
        sed -i -E 's/(Options[^#]*)\+?Indexes[[:space:]]*/\1/g' "$target"
        log_patched "Removed 'Indexes' from $target"
    done

    log_info "NOTE: Restart Apache to apply changes: systemctl restart apache2"

    # 조치 후 재검증
    check_apache_indexes AF_APACHE_ACTIVE AF_INDEXES_ENABLED

    if [ "$AF_INDEXES_ENABLED" = "no" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "Directory listing has been disabled."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "Indexes option still exists in some config files."
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-18", "SC-7"],
    "check_target": "Web service directory listing removal (Apache Indexes option)",
    "discussion": "Good: Apache is not running, or the Indexes option is not present in any config.\\nVulnerable: Indexes option is enabled, allowing directory contents to be listed by clients.",
    "check_content": "grep -rE 'Options.*Indexes' /etc/apache2/",
    "fix_text": "Remove 'Indexes' from all Options directives in /etc/apache2/, then restart apache2.",
    "payload": {
        "severity": "high",
        "port": [80, 443],
        "service": ["apache2", "httpd"],
        "protocol": ["TCP"],
        "threat": ["Directory listing exposes file structure and sensitive files"],
        "TTP": ["T1083"],
        "files_checked": ["$CONF_DIR (recursive)"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "apache_active": "$BF_APACHE_ACTIVE",
            "indexes_enabled": "$BF_INDEXES_ENABLED"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "apache_active": "$AF_APACHE_ACTIVE",
            "indexes_enabled": "$AF_INDEXES_ENABLED"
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
