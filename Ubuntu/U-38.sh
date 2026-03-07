#!/bin/bash
# U-38: 웹서비스 불필요한 파일 제거

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-38.log"
JSON_FILE="$DIR/results/U-38.json"
BACKUP_DIR="$DIR/backup/U-38"

WEB_ROOT="/var/www/html"
TARGET_DIRS=("manual" "manual-2.4" "samples" "icons" "docs")

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_APACHE_ACTIVE="no"
BF_FOUND_DIRS="N/A"
AF_APACHE_ACTIVE="no"
AF_FOUND_DIRS="N/A"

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
    name="${base}.${ts}.tar.gz"
    backup_path="$BACKUP_DIR/$name"

    tar czf "$backup_path" -C "$(dirname "$src")" "$base" 2>/dev/null
    log_backup "$src -> $backup_path"
    BACKUP_MADE="yes"
}

# Apache 활성 여부 및 불필요한 디렉토리 존재 여부 점검
# 인자: _active_var _found_var
# _found_var: 발견된 디렉토리명(공백 구분), "none" = 없음, "N/A" = Apache 미실행
check_unnecessary_files() {
    local -n _active="$1"
    local -n _found="$2"

    _active="no"
    _found="N/A"

    # Apache 활성 여부
    if ps -ef | grep -E "\b(apache2|httpd)\b" | grep -v grep > /dev/null 2>&1 || \
       { command -v systemctl > /dev/null 2>&1 && \
         { systemctl is-active apache2.service 2>/dev/null | grep -Eq "^(active|activating)" || \
           systemctl is-active httpd.service 2>/dev/null | grep -Eq "^(active|activating)"; }; }; then
        _active="yes"
    fi

    [ "$_active" = "no" ] && return

    local found_list=""
    for d in "${TARGET_DIRS[@]}"; do
        if [ -d "$WEB_ROOT/$d" ]; then
            found_list="$found_list $d"
        fi
    done

    if [ -n "$found_list" ]; then
        _found="${found_list# }"
    else
        _found="none"
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-38] Remove Unnecessary Web Service Files"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target: $WEB_ROOT"

    check_unnecessary_files BF_APACHE_ACTIVE BF_FOUND_DIRS

    if [ "$BF_APACHE_ACTIVE" = "yes" ] && [ "$BF_FOUND_DIRS" != "none" ]; then
        DETECT_STATUS="FAIL"
        for d in $BF_FOUND_DIRS; do
            log_detected "Found unnecessary directory: $WEB_ROOT/$d"
        done
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "Unnecessary default directories exist and must be removed."
    else
        log_ok "Detect status: PASS"
        if [ "$BF_APACHE_ACTIVE" = "yes" ]; then
            log_ok "No unnecessary default directories found."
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
        AF_FOUND_DIRS="$BF_FOUND_DIRS"
        return
    fi

    log "\n===================== Remediate Result ======================"

    for d in $BF_FOUND_DIRS; do
        local target="$WEB_ROOT/$d"
        if [ -d "$target" ]; then
            backup "$target"
            rm -rf "$target"
            log_patched "Removed directory: $target"
        fi
    done

    # 조치 후 재검증
    check_unnecessary_files AF_APACHE_ACTIVE AF_FOUND_DIRS

    if [ "$AF_FOUND_DIRS" = "none" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "All unnecessary directories have been removed."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "Still present: $AF_FOUND_DIRS"
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["CM-7", "SI-2"],
    "check_target": "Unnecessary default web files/directories removal ($WEB_ROOT)",
    "discussion": "Good: Apache is not running, or default directories (manual, samples, etc.) are removed.\\nVulnerable: Default directories expose version information and may contain exploitable examples.",
    "check_content": "ls -d $WEB_ROOT/{manual,manual-2.4,samples,icons,docs} 2>/dev/null",
    "fix_text": "Remove unnecessary default directories under $WEB_ROOT (manual, manual-2.4, samples, icons, docs).",
    "payload": {
        "severity": "medium",
        "port": [80, 443],
        "service": ["apache2", "httpd"],
        "protocol": ["TCP"],
        "threat": ["Information leakage via default web files"],
        "TTP": ["T1083"],
        "files_checked": ["$WEB_ROOT"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "apache_active": "$BF_APACHE_ACTIVE",
            "found_dirs": "$BF_FOUND_DIRS"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "apache_active": "$AF_APACHE_ACTIVE",
            "found_dirs": "$AF_FOUND_DIRS"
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
