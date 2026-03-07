#!/bin/bash
# U-33: DNS BIND 보안 버전 점검

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-33.log"
JSON_FILE="$DIR/results/U-33.json"
BACKUP_DIR="$DIR/backup/U-33"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_BIND_ACTIVE="no"
BF_BIND_VERSION="N/A"
BF_LATEST_VERSION="N/A"
AF_BIND_ACTIVE="no"
AF_BIND_VERSION="N/A"
AF_LATEST_VERSION="N/A"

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

# BIND 활성 여부 및 버전 점검
# 인자: _active_var _version_var _latest_var _status_var
check_bind() {
    local -n _active="$1"
    local -n _version="$2"
    local -n _latest="$3"
    local -n _status="$4"

    _active="no"
    _version="N/A"
    _latest="N/A"
    _status="PASS"

    # 프로세스 또는 systemd 활성 여부
    if ps -ef | grep -E "\bnamed\b" | grep -v grep > /dev/null 2>&1 || \
       { command -v systemctl > /dev/null 2>&1 && \
         systemctl is-active named.service 2>/dev/null | grep -Eq "^(active|activating)" || \
         systemctl is-active bind9.service 2>/dev/null | grep -Eq "^(active|activating)"; }; then
        _active="yes"
    fi

    [ "$_active" = "no" ] && return

    # 설치된 버전 추출
    local ver=""
    if command -v named > /dev/null 2>&1; then
        ver=$(named -v 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    fi
    if [ -z "$ver" ] && command -v dpkg > /dev/null 2>&1; then
        ver=$(dpkg -s bind9 2>/dev/null | grep '^Version' | awk '{print $2}' \
              | sed 's/^[0-9]*://' | cut -d'-' -f1)
    fi

    # apt 캐시에서 최신 버전 조회
    local latest=""
    if command -v apt-cache > /dev/null 2>&1; then
        latest=$(apt-cache policy bind9 2>/dev/null \
            | grep 'Candidate:' | awk '{print $2}' \
            | sed 's/^[0-9]*://' | cut -d'-' -f1)
    fi

    _version="${ver:-Unknown}"
    _latest="${latest:-Unknown}"

    # 버전 비교
    if [ "$_version" = "Unknown" ] || [ "$_latest" = "Unknown" ]; then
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
    log "\t\t[U-33] DNS BIND Security Version Check"
    log "============================================================="
    log_info "Time: $TS"

    local bf_status="PASS"
    check_bind BF_BIND_ACTIVE BF_BIND_VERSION BF_LATEST_VERSION bf_status
    DETECT_STATUS="$bf_status"

    log_info "BIND active            : $BF_BIND_ACTIVE"
    if [ "$BF_BIND_ACTIVE" = "yes" ]; then
        log_info "Installed version      : $BF_BIND_VERSION"
        log_info "Latest available (apt) : $BF_LATEST_VERSION"
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "BIND version ($BF_BIND_VERSION) is outdated or unknown. Latest: $BF_LATEST_VERSION."
        log_info "Recommendation: Upgrade BIND to the latest version."
    else
        log_ok "Detect status: PASS"
        if [ "$BF_BIND_ACTIVE" = "yes" ]; then
            log_ok "BIND is running the latest version ($BF_BIND_VERSION)."
        else
            log_ok "BIND service is not running."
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
        AF_BIND_ACTIVE="$BF_BIND_ACTIVE"
        AF_BIND_VERSION="$BF_BIND_VERSION"
        AF_LATEST_VERSION="$BF_LATEST_VERSION"
        return
    fi

    log "\n===================== Remediate Result ======================"

    backup /etc/bind/named.conf

    # BIND 업그레이드
    if command -v apt-get > /dev/null 2>&1; then
        apt-get update -qq && apt-get install --only-upgrade -y bind9
        log_patched "BIND upgraded via apt-get."
    elif command -v yum > /dev/null 2>&1; then
        yum update -y bind
        log_patched "BIND upgraded via yum."
    else
        log_error "No supported package manager found. Upgrade manually."
    fi

    log_info "NOTE: Restart BIND to apply the upgrade: systemctl restart bind9"

    # 조치 후 재검증
    local af_status="PASS"
    check_bind AF_BIND_ACTIVE AF_BIND_VERSION AF_LATEST_VERSION af_status

    if [ "$af_status" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "BIND is now up to date ($AF_BIND_VERSION)."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "BIND version ($AF_BIND_VERSION) is still outdated. Latest: $AF_LATEST_VERSION."
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["CM-6"],
    "check_target": "DNS BIND security version check (installed vs. apt latest)",
    "discussion": "Good: BIND is not running, or running the latest available version.\\nVulnerable: BIND is running an outdated version with known vulnerabilities.",
    "check_content": "named -v\\napt-cache policy bind9 | grep Candidate",
    "fix_text": "apt-get install --only-upgrade bind9 && systemctl restart bind9",
    "payload": {
        "severity": "high",
        "port": [53],
        "service": ["bind9", "named"],
        "protocol": ["UDP", "TCP"],
        "threat": ["DNS cache poisoning", "Remote code execution via BIND vulnerability"],
        "TTP": ["T1584", "T1190"],
        "files_checked": ["/etc/bind/named.conf"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "bind_active": "$BF_BIND_ACTIVE",
            "bind_version": "$BF_BIND_VERSION",
            "latest_version": "$BF_LATEST_VERSION"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "bind_active": "$AF_BIND_ACTIVE",
            "bind_version": "$AF_BIND_VERSION",
            "latest_version": "$AF_LATEST_VERSION"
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
