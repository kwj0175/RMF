#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-26.log"
JSON_FILE="$DIR/results/U-26.json"
BACKUP_DIR="$DIR/backup/U-26"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_AUTOMOUNT_ACTIVE="no"
BF_AUTOMOUNT_ENABLED="no"
AF_AUTOMOUNT_ACTIVE="no"
AF_AUTOMOUNT_ENABLED="no"

SYSTEMD_UNIT="autofs"
SERVICE_REGEX="automount|automountd|autofs"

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

# automount/autofs 활성화 여부 점검
# 인자: _active_var _enabled_var
check_autofs() {
    local -n _active="$1"
    local -n _enabled="$2"

    _active="no"
    _enabled="no"

    # 프로세스 점검
    if ps -ef | grep -E "$SERVICE_REGEX" | grep -v grep > /dev/null 2>&1; then
        _active="yes"
    fi

    # systemd 점검
    if command -v systemctl > /dev/null 2>&1; then
        if systemctl is-active --quiet "$SYSTEMD_UNIT" 2>/dev/null; then
            _active="yes"
        fi
        if systemctl is-enabled --quiet "$SYSTEMD_UNIT" 2>/dev/null; then
            _enabled="yes"
        fi
    fi

    # SysV RC 스크립트 점검
    if ls /etc/rc.d/rc*.d/* 2>/dev/null | grep -qE "$SERVICE_REGEX"; then
        _enabled="yes"
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-26] Automountd / Autofs Removal Check"
    log "============================================================="
    log_info "Time: $TS"

    check_autofs BF_AUTOMOUNT_ACTIVE BF_AUTOMOUNT_ENABLED

    if [ "$BF_AUTOMOUNT_ACTIVE" = "yes" ] || [ "$BF_AUTOMOUNT_ENABLED" = "yes" ]; then
        DETECT_STATUS="FAIL"
        log_detected "automount/autofs is active or enabled at boot."
        log_info "Process active : $BF_AUTOMOUNT_ACTIVE"
        log_info "Service enabled: $BF_AUTOMOUNT_ENABLED"
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "Automount service must be stopped and disabled."
    else
        log_ok "Detect status: PASS"
        log_ok "Automount/autofs service is not active or enabled."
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
        AF_AUTOMOUNT_ACTIVE="$BF_AUTOMOUNT_ACTIVE"
        AF_AUTOMOUNT_ENABLED="$BF_AUTOMOUNT_ENABLED"
        return
    fi

    log "\n===================== Remediate Result ======================"

    # systemd 서비스 중지/비활성화/마스킹
    if command -v systemctl > /dev/null 2>&1; then
        systemctl stop    "$SYSTEMD_UNIT" 2>/dev/null || true
        systemctl disable "$SYSTEMD_UNIT" 2>/dev/null || true
        systemctl mask    "$SYSTEMD_UNIT" 2>/dev/null || true
        log_patched "Stopped/disabled/masked systemd unit: $SYSTEMD_UNIT"
    fi

    # 남은 프로세스 강제 종료
    local pids
    pids=$(ps -ef | grep -E "$SERVICE_REGEX" | grep -v grep | awk '{print $2}')
    if [ -n "$pids" ]; then
        for pid in $pids; do
            kill -9 "$pid" 2>/dev/null || true
        done
        log_patched "Killed automount processes: $pids"
    fi

    # SysV RC 스크립트 이름 변경 (S→_S)
    while IFS= read -r rc_file; do
        [ -f "$rc_file" ] || continue
        backup "$rc_file"
        mv "$rc_file" "$(dirname "$rc_file")/_$(basename "$rc_file")" 2>/dev/null || true
        log_patched "Renamed RC script: $rc_file"
    done < <(ls /etc/rc.d/rc*.d/* 2>/dev/null | grep -E "$SERVICE_REGEX" || true)

    # 조치 후 재검증
    check_autofs AF_AUTOMOUNT_ACTIVE AF_AUTOMOUNT_ENABLED

    if [ "$AF_AUTOMOUNT_ACTIVE" = "no" ] && [ "$AF_AUTOMOUNT_ENABLED" = "no" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "Automount/autofs service has been disabled."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "Process active : $AF_AUTOMOUNT_ACTIVE"
        log_detected "Service enabled: $AF_AUTOMOUNT_ENABLED"
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["CM-7"],
    "check_target": "Automountd / autofs service deactivation",
    "discussion": "Good: automount/autofs service is disabled and not running.\\nVulnerable: automount/autofs is active or enabled, allowing automatic mounting of file systems which may expose sensitive data.",
    "check_content": "ps -ef | grep -E 'automount|autofs'\\nsystemctl is-active autofs\\nsystemctl is-enabled autofs",
    "fix_text": "systemctl stop autofs\\nsystemctl disable autofs\\nsystemctl mask autofs",
    "payload": {
        "severity": "medium",
        "port": [],
        "service": ["automount", "autofs"],
        "protocol": [],
        "threat": ["Unauthorized mounting of external file systems", "Data exposure via auto-mounted shares"],
        "TTP": ["T1025", "T1098"],
        "files_checked": ["/etc/rc.d/rc*.d/*", "/usr/lib/systemd/system/autofs.service"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "automount_active": "$BF_AUTOMOUNT_ACTIVE",
            "automount_enabled": "$BF_AUTOMOUNT_ENABLED"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "automount_active": "$AF_AUTOMOUNT_ACTIVE",
            "automount_enabled": "$AF_AUTOMOUNT_ENABLED"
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
