#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-29.log"
JSON_FILE="$DIR/results/U-29.json"
BACKUP_DIR="$DIR/backup/U-29"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_SERVICE_ACTIVE="no"
AF_SERVICE_ACTIVE="no"

VULN_ITEMS=()
VULN_TYPES=()

TARGET_INETD=("tftp" "talk" "ntalk")
TARGET_XINETD=("tftp" "talk" "ntalk")
TARGET_UNITS=(
    "tftp.service" "tftpd.service" "tftpd-hpa.service" "tftp.socket" "tftpd.socket"
    "talk.service" "talk.socket"
    "ntalk.service" "ntalk.socket"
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

# tftp/talk/ntalk 서비스 활성화 여부 점검
# 인자: _items_var _types_var _active_var
check_services() {
    local -n _items="$1"
    local -n _types="$2"
    local -n _active="$3"

    _items=()
    _types=()
    _active="no"

    # 프로세스 점검
    for svc in "${TARGET_INETD[@]}"; do
        if ps -ef | grep -E "\b${svc}\b" | grep -v grep > /dev/null 2>&1; then
            _items+=("process:$svc")
            _types+=("PROCESS")
            _active="yes"
        fi
    done

    # systemd 점검 (service/socket 유닛 직접 명시)
    if command -v systemctl > /dev/null 2>&1; then
        for unit in "${TARGET_UNITS[@]}"; do
            if systemctl list-unit-files "$unit" 2>/dev/null | grep -q "$unit"; then
                if systemctl is-active "$unit" 2>/dev/null | grep -Eq "^(active|activating)"; then
                    _items+=("$unit")
                    _types+=("SYSTEMD")
                    _active="yes"
                fi
            fi
        done
    fi

    # inetd 점검
    if [ -f /etc/inetd.conf ]; then
        while IFS= read -r line; do
            local svc
            svc=$(printf '%s' "$line" | awk '{print $1}')
            _items+=("inetd:$svc")
            _types+=("INETD")
            _active="yes"
        done < <(grep -vE "^[[:space:]]*#|^[[:space:]]*$" /etc/inetd.conf \
                 | grep -Ei "\b(tftp|talk|ntalk)\b")
    fi

    # xinetd 점검
    if [ -d /etc/xinetd.d ]; then
        for svc in "${TARGET_XINETD[@]}"; do
            if [ -f "/etc/xinetd.d/$svc" ]; then
                if ! grep -iq "disable[[:space:]]*=[[:space:]]*yes" "/etc/xinetd.d/$svc"; then
                    _items+=("xinetd:$svc")
                    _types+=("XINETD")
                    _active="yes"
                fi
            fi
        done
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-29] tftp / talk / ntalk Service Deactivation"
    log "============================================================="
    log_info "Time: $TS"

    local bf_items=() bf_types=()
    check_services bf_items bf_types BF_SERVICE_ACTIVE
    VULN_ITEMS=("${bf_items[@]}")
    VULN_TYPES=("${bf_types[@]}")

    if [ "$BF_SERVICE_ACTIVE" = "yes" ]; then
        DETECT_STATUS="FAIL"
        for item in "${VULN_ITEMS[@]}"; do
            log_detected "Active service: $item"
        done
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "tftp/talk/ntalk services are active and must be disabled."
    else
        log_ok "Detect status: PASS"
        log_ok "No tftp/talk/ntalk services are active."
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
        AF_SERVICE_ACTIVE="$BF_SERVICE_ACTIVE"
        return
    fi

    log "\n===================== Remediate Result ======================"

    local inetd_modified="no"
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
                systemctl stop    "$item" 2>/dev/null || true
                systemctl disable "$item" 2>/dev/null || true
                systemctl mask    "$item" 2>/dev/null || true
                log_patched "Stopped/disabled/masked: $item"
                ;;
            INETD)
                local svc="${item#inetd:}"
                if [ "$inetd_modified" = "no" ]; then
                    backup /etc/inetd.conf
                    inetd_modified="yes"
                fi
                sed -i -E "s/^([[:space:]]*${svc}[[:space:]])/# \1/i" /etc/inetd.conf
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
    check_services af_items af_types AF_SERVICE_ACTIVE

    if [ "$AF_SERVICE_ACTIVE" = "no" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "All tftp/talk/ntalk services have been disabled."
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
    "control_family": ["SC-7", "AC-4"],
    "check_target": "tftp / talk / ntalk service deactivation",
    "discussion": "Good: tftp, talk, ntalk services are all disabled.\\nVulnerable: Any of these services are active — tftp allows unauthenticated file transfer, talk/ntalk expose internal user sessions.",
    "check_content": "ps -ef | grep -E 'tftp|talk|ntalk'\\nsystemctl is-active tftp.socket tftpd.socket\\ngrep -Ei 'tftp|talk|ntalk' /etc/inetd.conf",
    "fix_text": "systemd) systemctl stop/disable/mask tftp.socket tftpd.socket talk.socket ntalk.socket\\ninetd) Comment out tftp/talk/ntalk in /etc/inetd.conf\\nxinetd) Set 'disable = yes' in /etc/xinetd.d/{tftp,talk,ntalk}",
    "payload": {
        "severity": "high",
        "port": [69, 517, 518],
        "service": ["tftp", "tftpd", "talk", "ntalk"],
        "protocol": ["UDP"],
        "threat": ["Unauthenticated file read/write via tftp", "Internal session eavesdropping via talk/ntalk"],
        "TTP": ["T1046", "T1078"],
        "files_checked": ["/etc/inetd.conf", "/etc/xinetd.d/tftp", "/etc/xinetd.d/talk", "/etc/xinetd.d/ntalk"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "services_active": "$BF_SERVICE_ACTIVE"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "services_active": "$AF_SERVICE_ACTIVE"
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
