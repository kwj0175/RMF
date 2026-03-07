#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-30.log"
JSON_FILE="$DIR/results/U-30.json"
BACKUP_DIR="$DIR/backup/U-30"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_SENDMAIL_ACTIVE="no"
BF_SENDMAIL_VERSION="N/A"
BF_LATEST_VERSION="N/A"
AF_SENDMAIL_ACTIVE="no"
AF_SENDMAIL_VERSION="N/A"
AF_LATEST_VERSION="N/A"

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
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

# sendmail 활성 여부 및 버전 점검
# 인자: _active_var _version_var _latest_var _status_var
check_sendmail() {
    local -n _active="$1"
    local -n _version="$2"
    local -n _latest="$3"
    local -n _status="$4"

    _active="no"
    _version="N/A"
    _latest="N/A"
    _status="PASS"

    # 프로세스 또는 systemd 활성 여부
    if ps -ef | grep "sendmail" | grep -v grep > /dev/null 2>&1 || \
       { command -v systemctl > /dev/null 2>&1 && \
         systemctl is-active sendmail.service 2>/dev/null | grep -Eq "^(active|activating)"; }; then
        _active="yes"
    fi

    [ "$_active" = "no" ] && return

    # 설치된 버전 추출
    local ver=""
    if command -v sendmail > /dev/null 2>&1; then
        ver=$(sendmail -d0.1 < /dev/null 2>&1 | grep -i "Version" | awk '{print $2}' | head -1)
    fi
    if [ -z "$ver" ] && command -v dpkg > /dev/null 2>&1; then
        ver=$(dpkg -s sendmail 2>/dev/null | grep '^Version' | awk '{print $2}' | cut -d'-' -f1)
    fi
    if [ -z "$ver" ] && command -v rpm > /dev/null 2>&1; then
        ver=$(rpm -q --queryformat '%{VERSION}' sendmail 2>/dev/null)
    fi

    # apt 캐시에서 최신 버전 조회
    local latest=""
    if command -v apt-cache > /dev/null 2>&1; then
        latest=$(apt-cache policy sendmail 2>/dev/null \
            | grep 'Candidate:' | awk '{print $2}' | cut -d'-' -f1)
    fi

    if [ -n "$ver" ]; then
        _version="$ver"
    else
        _version="Unknown"
    fi

    if [ -n "$latest" ]; then
        _latest="$latest"
    else
        _latest="Unknown"
    fi

    # 버전 비교
    if [ "$_version" = "Unknown" ] || [ "$_latest" = "Unknown" ]; then
        # 버전 확인 불가 → 보안상 FAIL
        _status="FAIL"
    else
        local lower
        lower=$(printf '%s\n' "$_latest" "$_version" | sort -V | head -1)
        if [ "$lower" = "$_version" ] && [ "$_version" != "$_latest" ]; then
            _status="FAIL"
        fi
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-30] Sendmail Version Check"
    log "============================================================="
    log_info "Time: $TS"

    local bf_status="PASS"
    check_sendmail BF_SENDMAIL_ACTIVE BF_SENDMAIL_VERSION BF_LATEST_VERSION bf_status
    DETECT_STATUS="$bf_status"

    log_info "Sendmail active        : $BF_SENDMAIL_ACTIVE"
    if [ "$BF_SENDMAIL_ACTIVE" = "yes" ]; then
        log_info "Installed version      : $BF_SENDMAIL_VERSION"
        log_info "Latest available (apt) : $BF_LATEST_VERSION"
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "Sendmail version ($BF_SENDMAIL_VERSION) is outdated or unknown. Latest: $BF_LATEST_VERSION."
        log_info "Recommendation: Stop service if unused, or upgrade to the latest version."
    else
        log_ok "Detect status: PASS"
        if [ "$BF_SENDMAIL_ACTIVE" = "yes" ]; then
            log_ok "Sendmail is running the latest version ($BF_SENDMAIL_VERSION)."
        else
            log_ok "Sendmail is not running."
        fi
    fi
    log "=============================================================\n"
}

remediate() {
    if [ "$DETECT_STATUS" != "FAIL" ]; then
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
        AF_SENDMAIL_ACTIVE="$BF_SENDMAIL_ACTIVE"
        AF_SENDMAIL_VERSION="$BF_SENDMAIL_VERSION"
        return
    fi

    log "\n===================== Remediate Result ======================"
    log_info "Stopping sendmail service (version upgrade must be done manually)."

    backup /etc/mail/sendmail.cf

    # 프로세스 강제 종료
    if pgrep -f sendmail > /dev/null 2>&1; then
        local proc_file="$BACKUP_DIR/process_sendmail.bak"
        ps -ef | grep sendmail > "$proc_file" 2>&1 || true
        BACKUP_MADE="yes"
        pkill -9 -f sendmail 2>/dev/null || true
        log_patched "Killed sendmail processes."
    fi

    # systemd 서비스 중지/비활성화
    if command -v systemctl > /dev/null 2>&1; then
        local status_file="$BACKUP_DIR/sendmail.status.bak"
        systemctl status sendmail > "$status_file" 2>&1 || true
        BACKUP_MADE="yes"
        systemctl stop    sendmail 2>/dev/null || true
        systemctl disable sendmail 2>/dev/null || true
        log_patched "Stopped and disabled sendmail.service."
    fi

    # 조치 후 재검증
    local af_status="PASS"
    check_sendmail AF_SENDMAIL_ACTIVE AF_SENDMAIL_VERSION AF_LATEST_VERSION af_status

    if [ "$AF_SENDMAIL_ACTIVE" = "no" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "Sendmail has been stopped."
        log_info "NOTE: Version upgrade to the latest version is still required if sendmail is needed."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "Sendmail is still running (version: $AF_SENDMAIL_VERSION)."
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["SI-2"],
    "check_target": "Sendmail version check (installed vs. apt latest)",
    "discussion": "Good: Sendmail is not running, or running the latest available version.\\nVulnerable: Sendmail is running an outdated version with known vulnerabilities.",
    "check_content": "sendmail -d0.1 < /dev/null 2>&1 | grep Version\\napt-cache policy sendmail | grep Candidate",
    "fix_text": "If sendmail is not needed: systemctl stop sendmail && systemctl disable sendmail\\nIf sendmail is needed: apt-get upgrade sendmail",
    "payload": {
        "severity": "high",
        "port": [25],
        "service": ["sendmail"],
        "protocol": ["TCP"],
        "threat": ["Remote code execution via sendmail vulnerability", "Privilege escalation via SUID sendmail binary"],
        "TTP": ["T1190", "T1068"],
        "files_checked": ["/etc/mail/sendmail.cf"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "sendmail_active": "$BF_SENDMAIL_ACTIVE",
            "sendmail_version": "$BF_SENDMAIL_VERSION",
            "latest_version": "$BF_LATEST_VERSION"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "sendmail_active": "$AF_SENDMAIL_ACTIVE",
            "sendmail_version": "$AF_SENDMAIL_VERSION",
            "latest_version": "$AF_LATEST_VERSION"
        }
    ]
}
EOF
}

main() {
    init_path
    detect
    remediate
    write_json

    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ "$BACKUP_MADE" = "yes" ]; then
        log_info "$BACKUP_DIR"
    fi
}

main
