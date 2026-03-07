#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-28.log"
JSON_FILE="$DIR/results/U-28.json"
BACKUP_DIR="$DIR/backup/U-28"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_NIS_ACTIVE="no"
AF_NIS_ACTIVE="no"

VULN_ITEMS=()
VULN_TYPES=()

# KISA 가이드 기준 NIS 서비스 목록
TARGET_NIS_SERVICES=(
    "ypserv" "ypbind" "ypxfrd" "rpc.yppasswdd" "rpc.ypupdated" "nis"
)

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

# NIS 서비스 활성화 여부 점검
# 인자: _items_var _types_var _active_var
check_nis_services() {
    local -n _items="$1"
    local -n _types="$2"
    local -n _active="$3"

    _items=()
    _types=()
    _active="no"

    for svc in "${TARGET_NIS_SERVICES[@]}"; do
        local pattern
        pattern="$(printf '%s' "$svc" | sed 's/\./\\./g')"

        # 프로세스 점검
        if ps -ef | grep -E "\b${pattern}\b" | grep -v grep > /dev/null 2>&1; then
            _items+=("process:$svc")
            _types+=("PROCESS")
            _active="yes"
        fi

        # systemd 점검
        if command -v systemctl > /dev/null 2>&1; then
            if systemctl list-unit-files "${svc}.service" 2>/dev/null \
                | grep -q "${svc}.service"; then
                if systemctl is-active "${svc}.service" 2>/dev/null \
                    | grep -Eq "^(active|activating)"; then
                    _items+=("${svc}.service")
                    _types+=("SYSTEMD")
                    _active="yes"
                fi
            fi
        fi
    done
}

detect() {
    log "============================================================="
    log "\t\t[U-28] NIS / NIS+ Service Check"
    log "============================================================="
    log_info "Time: $TS"

    local bf_items=() bf_types=()
    check_nis_services bf_items bf_types BF_NIS_ACTIVE
    VULN_ITEMS=("${bf_items[@]}")
    VULN_TYPES=("${bf_types[@]}")

    if [ "$BF_NIS_ACTIVE" = "yes" ]; then
        DETECT_STATUS="FAIL"
        for item in "${VULN_ITEMS[@]}"; do
            log_detected "Active NIS service: $item"
        done
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "NIS services are active and must be disabled."
    else
        log_ok "Detect status: PASS"
        log_ok "No NIS services are active."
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
        AF_NIS_ACTIVE="$BF_NIS_ACTIVE"
        return
    fi

    log "\n===================== Remediate Result ======================"

    for i in "${!VULN_ITEMS[@]}"; do
        local type="${VULN_TYPES[$i]}"
        local item="${VULN_ITEMS[$i]}"

        case "$type" in
            PROCESS)
                local svc="${item#process:}"
                local proc_file="$BACKUP_DIR/process_${svc}.bak"
                ps -ef | grep "$svc" > "$proc_file" 2>&1 || true
                BACKUP_MADE="yes"
                pkill -9 -f "$svc" 2>/dev/null || true
                log_patched "Killed process: $svc"
                ;;
            SYSTEMD)
                local status_file="$BACKUP_DIR/${item}.status.bak"
                systemctl status "$item" > "$status_file" 2>&1 || true
                BACKUP_MADE="yes"
                systemctl stop    "$item" 2>/dev/null || true
                systemctl disable "$item" 2>/dev/null || true
                systemctl mask    "$item" 2>/dev/null || true
                log_patched "Stopped/disabled/masked: $item"
                ;;
        esac
    done

    # 조치 후 재검증
    local af_items=() af_types=()
    check_nis_services af_items af_types AF_NIS_ACTIVE

    if [ "$AF_NIS_ACTIVE" = "no" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "All NIS services have been disabled."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        for item in "${af_items[@]}"; do
            log_detected "Still active: $item"
        done
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["CM-7"],
    "check_target": "NIS / NIS+ service deactivation (ypserv, ypbind, ypxfrd, rpc.yppasswdd, rpc.ypupdated)",
    "discussion": "Good: NIS services are disabled or NIS+ is used instead.\\nVulnerable: NIS services (ypserv, ypbind, etc.) are active, exposing user/password information via unencrypted NIS protocol.",
    "check_content": "ps -ef | grep -E 'ypserv|ypbind|ypxfrd'\\nsystemctl is-active ypserv.service ypbind.service",
    "fix_text": "systemctl stop ypserv ypbind ypxfrd\\nsystemctl disable ypserv ypbind ypxfrd\\nsystemctl mask ypserv ypbind ypxfrd",
    "payload": {
        "severity": "high",
        "port": [],
        "service": ["ypserv", "ypbind", "ypxfrd", "rpc.yppasswdd", "rpc.ypupdated"],
        "protocol": ["TCP", "UDP"],
        "threat": ["Unauthorized access via NIS credential exposure", "Privilege escalation via NIS map manipulation"],
        "TTP": ["T1078", "T1046"],
        "files_checked": []
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "nis_active": "$BF_NIS_ACTIVE"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "nis_active": "$AF_NIS_ACTIVE"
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
