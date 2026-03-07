#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-27.log"
JSON_FILE="$DIR/results/U-27.json"
BACKUP_DIR="$DIR/backup/U-27"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_RPC_ACTIVE="no"
AF_RPC_ACTIVE="no"

VULN_ITEMS=()
VULN_TYPES=()

# KISA 가이드 기준 불필요한 RPC 서비스 목록
TARGET_RPC_SERVICES=(
    "rpc.cmsd" "cmsd"
    "rpc.ttdbserverd" "ttdbserverd"
    "sadmind"
    "rusersd" "rpc.rusersd"
    "walld" "rpc.walld"
    "sprayd" "rpc.sprayd"
    "rstatd" "rpc.rstatd"
    "rpc.nisd" "nisd"
    "rexd" "rpc.rexd"
    "rpc.pcnfsd" "pcnfsd"
    "rpc.statd" "rpc-statd" "statd"
    "rpc.ypupdated" "ypupdated"
    "rpc.rquotad" "rquotad"
    "kcms_server"
    "cachefsd"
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

# 불필요한 RPC 서비스 활성화 여부 점검
# 인자: _items_var _types_var _active_var
check_rpc_services() {
    local -n _items="$1"
    local -n _types="$2"
    local -n _active="$3"

    _items=()
    _types=()
    _active="no"

    for svc in "${TARGET_RPC_SERVICES[@]}"; do
        # inetd 점검
        if [ -f /etc/inetd.conf ]; then
            if grep -vE "^[[:space:]]*#|^[[:space:]]*$" /etc/inetd.conf \
                | grep -qw "$svc"; then
                _items+=("inetd:$svc")
                _types+=("INETD")
                _active="yes"
            fi
        fi

        # xinetd 점검
        if [ -d /etc/xinetd.d ] && [ -f "/etc/xinetd.d/$svc" ]; then
            if ! grep -iq "disable[[:space:]]*=[[:space:]]*yes" "/etc/xinetd.d/$svc"; then
                _items+=("xinetd:$svc")
                _types+=("XINETD")
                _active="yes"
            fi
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
    log "\t\t[U-27] Unnecessary RPC Service Check"
    log "============================================================="
    log_info "Time: $TS"

    local bf_items=() bf_types=()
    check_rpc_services bf_items bf_types BF_RPC_ACTIVE
    VULN_ITEMS=("${bf_items[@]}")
    VULN_TYPES=("${bf_types[@]}")

    if [ "$BF_RPC_ACTIVE" = "yes" ]; then
        DETECT_STATUS="FAIL"
        for item in "${VULN_ITEMS[@]}"; do
            log_detected "Active RPC service: $item"
        done
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "Unnecessary RPC services are active and must be disabled."
    else
        log_ok "Detect status: PASS"
        log_ok "No unnecessary RPC services are active."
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
        AF_RPC_ACTIVE="$BF_RPC_ACTIVE"
        return
    fi

    log "\n===================== Remediate Result ======================"

    local inetd_modified="no"
    for i in "${!VULN_ITEMS[@]}"; do
        local type="${VULN_TYPES[$i]}"
        local item="${VULN_ITEMS[$i]}"

        case "$type" in
            INETD)
                local svc="${item#inetd:}"
                if [ "$inetd_modified" = "no" ]; then
                    backup /etc/inetd.conf
                    inetd_modified="yes"
                fi
                local escaped_svc
                escaped_svc="$(printf '%s' "$svc" | sed 's/\./\\./g')"
                sed -ri "s/^([[:space:]]*${escaped_svc}[[:space:]])/# \1/g" /etc/inetd.conf
                log_patched "Commented out inetd entry: $svc"
                ;;
            XINETD)
                local svc="${item#xinetd:}"
                local cfg="/etc/xinetd.d/$svc"
                backup "$cfg"
                if grep -iq 'disable' "$cfg"; then
                    sed -i 's/disable[[:space:]]*=[[:space:]]*no/disable = yes/gi' "$cfg"
                else
                    sed -i '/}/i\    disable = yes' "$cfg"
                fi
                log_patched "Set disable = yes in $cfg"
                ;;
            SYSTEMD)
                systemctl stop    "$item" 2>/dev/null || true
                systemctl disable "$item" 2>/dev/null || true
                systemctl mask    "$item" 2>/dev/null || true
                log_patched "Stopped/disabled/masked systemd unit: $item"
                ;;
        esac
    done

    # 서비스 재시작
    if command -v systemctl > /dev/null 2>&1; then
        systemctl daemon-reload 2>/dev/null || true
        if [ "$inetd_modified" = "yes" ]; then
            systemctl restart openbsd-inetd 2>/dev/null \
                || systemctl restart inetd 2>/dev/null \
                || true
        fi
        if [ -d /etc/xinetd.d ]; then
            systemctl restart xinetd 2>/dev/null || true
        fi
    fi

    # 조치 후 재검증
    local af_items=() af_types=()
    check_rpc_services af_items af_types AF_RPC_ACTIVE

    if [ "$AF_RPC_ACTIVE" = "no" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "All unnecessary RPC services have been disabled."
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
    "check_target": "Unnecessary RPC service deactivation (cmsd, ttdbserverd, sadmind, rusersd, walld, etc.)",
    "discussion": "Good: Unnecessary RPC services are disabled.\\nVulnerable: Unnecessary RPC services (e.g., cmsd, sadmind, rexd) are active, exposing the system to remote exploitation.",
    "check_content": "grep -vE '^#' /etc/inetd.conf | grep -w '<rpc_service>'\\nls /etc/xinetd.d/ | grep <rpc_service>\\nsystemctl is-active <rpc_service>.service",
    "fix_text": "inetd) Comment out RPC service lines in /etc/inetd.conf\\nxinetd) Set 'disable = yes' in /etc/xinetd.d/<service>\\nsystemd) systemctl stop/disable/mask <service>.service",
    "payload": {
        "severity": "high",
        "port": [],
        "service": ["rpc.cmsd", "rpc.ttdbserverd", "sadmind", "rusersd", "walld", "sprayd", "rstatd", "rpc.nisd", "rexd", "rpc.pcnfsd", "rpc.statd", "rpc.ypupdated", "rpc.rquotad", "kcms_server", "cachefsd"],
        "protocol": ["TCP", "UDP"],
        "threat": ["Remote code execution via vulnerable RPC services", "Buffer overflow exploitation", "Denial of Service"],
        "TTP": ["T1210", "T1068"],
        "files_checked": ["/etc/inetd.conf", "/etc/xinetd.d/"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "rpc_services_active": "$BF_RPC_ACTIVE"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "rpc_services_active": "$AF_RPC_ACTIVE"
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
