#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-23.log"
JSON_FILE="$DIR/results/U-23.json"
BACKUP_DIR="$DIR/backup/U-23"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_DOS_ACTIVE="no"
AF_DOS_ACTIVE="no"

VULN_ITEMS=()
VULN_TYPES=()

TARGET_SERVICES=("echo" "discard" "daytime" "chargen")

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
}

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }
log_info() { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
log_ok() { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_error() { echo -e "\033[31m\033[1m[ERROR] $*\033[0m"; log_file "[ERROR] $*"; }
log_backup() { echo -e "\033[37m[BACKUP] $*\033[0m"; log_file "[BACKUP] $*"; }
log_patched() { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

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

# DoS 취약 서비스 활성화 여부 점검
# 인자: _items_var _types_var _active_var
check_dos_services() {
    local -n _items="$1"
    local -n _types="$2"
    local -n _active="$3"

    _items=()
    _types=()
    _active="no"

    # inetd
    if [ -f /etc/inetd.conf ]; then
        for svc in "${TARGET_SERVICES[@]}"; do
            if grep -Eiq "^[[:space:]]*${svc}\b" /etc/inetd.conf; then
                _items+=("inetd:$svc")
                _types+=("INETD")
                _active="yes"
            fi
        done
    fi

    # xinetd
    if [ -d /etc/xinetd.d ]; then
        for svc in "${TARGET_SERVICES[@]}"; do
            local cfg="/etc/xinetd.d/$svc"
            if [ -f "$cfg" ] && ! grep -iq 'disable[[:space:]]*=[[:space:]]*yes' "$cfg"; then
                _items+=("xinetd:$svc")
                _types+=("XINETD")
                _active="yes"
            fi
        done
    fi

    # systemd
    if command -v systemctl > /dev/null 2>&1; then
        for svc in "${TARGET_SERVICES[@]}"; do
            for unit in "${svc}.socket" "${svc}-stream.socket" "${svc}-dgram.socket" "${svc}.service"; do
                if systemctl list-unit-files 2>/dev/null | grep -q "^$unit"; then
                    if systemctl is-active "$unit" 2>/dev/null | grep -Eq "^(active|activating)"; then
                        _items+=("$unit")
                        _types+=("SYSTEMD")
                        _active="yes"
                    fi
                fi
            done
        done
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-23] DoS Vulnerable Service Deactivation"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target services: echo, discard, daytime, chargen"

    local bf_items=() bf_types=()
    check_dos_services bf_items bf_types BF_DOS_ACTIVE
    VULN_ITEMS=("${bf_items[@]}")
    VULN_TYPES=("${bf_types[@]}")

    if [ "$BF_DOS_ACTIVE" = "yes" ]; then
        DETECT_STATUS="FAIL"
        for item in "${VULN_ITEMS[@]}"; do
            log_detected "Active DoS-vulnerable service: $item"
        done
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "DoS-vulnerable services are active and must be disabled."
    else
        log_ok "Detect status: PASS"
        log_ok "No DoS-vulnerable services (echo/discard/daytime/chargen) are active."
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
            systemctl restart openbsd-inetd 2>/dev/null || systemctl restart inetd 2>/dev/null || true
        fi
        if [ -d /etc/xinetd.d ]; then
            systemctl restart xinetd 2>/dev/null || true
        fi
    fi

    # 조치 후 재검증
    local af_items=() af_types=()
    check_dos_services af_items af_types AF_DOS_ACTIVE

    if [ "$AF_DOS_ACTIVE" = "no" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "All DoS-vulnerable services have been disabled."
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
    "check_target": "DoS-vulnerable service activation (echo/discard/daytime/chargen via inetd/xinetd/systemd)",
    "discussion": "Good: echo, discard, daytime, chargen services are all disabled or not installed.\\nVulnerable: Any of these services are active, enabling DoS and amplification attacks.",
    "check_content": "grep -Ei '^(echo|discard|daytime|chargen)' /etc/inetd.conf\\ngrep -i 'disable = no' /etc/xinetd.d/{echo,discard,daytime,chargen}\\nsystemctl is-active echo.socket discard.socket daytime.socket chargen.socket",
    "fix_text": "inetd) Comment out echo/discard/daytime/chargen lines in /etc/inetd.conf\\nxinetd) Set 'disable = yes' in /etc/xinetd.d/{echo,discard,daytime,chargen}\\nsystemd) systemctl stop/disable/mask <unit>",
    "payload": {
        "severity": "high",
        "port": [7, 9, 13, 19],
        "service": ["echo", "discard", "daytime", "chargen"],
        "protocol": ["TCP", "UDP"],
        "threat": ["DoS", "Amplification Attack"],
        "TTP": ["T1498", "T1499"],
        "files_checked": ["/etc/inetd.conf", "/etc/xinetd.d/echo", "/etc/xinetd.d/discard", "/etc/xinetd.d/daytime", "/etc/xinetd.d/chargen"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "dos_services_active": "$BF_DOS_ACTIVE"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "dos_services_active": "$AF_DOS_ACTIVE"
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
