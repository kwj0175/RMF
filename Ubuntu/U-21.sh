#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-21.log"
JSON_FILE="$DIR/results/U-21.json"
BACKUP_DIR="$DIR/backup/U-21"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_R_SERVICES_ACTIVE="no"
AF_R_SERVICES_ACTIVE="no"

VULN_ITEMS=()
VULN_TYPES=()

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
    local ts base name

    if [ ! -f "$src" ]; then
        return
    fi

    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    local backup_path="$BACKUP_DIR/$name"

    cp -p -- "$src" "$backup_path"
    log_backup "$src -> $backup_path"
    BACKUP_MADE="yes"
}

# r-service 활성화 여부 점검
# 인자: _items_var _types_var _active_var
check_rservices() {
    local -n _items="$1"
    local -n _types="$2"
    local -n _active="$3"

    _items=()
    _types=()
    _active="no"

    # systemd
    if command -v systemctl > /dev/null 2>&1; then
        local units=(rlogin.socket rexec.socket rsh.socket rlogin.service rexec.service rsh.service)
        for u in "${units[@]}"; do
            if systemctl list-unit-files 2>/dev/null | grep -q "^$u"; then
                if systemctl is-active "$u" 2>/dev/null | grep -Eq "^(active|activating)"; then
                    _items+=("$u")
                    _types+=("SYSTEMD")
                    _active="yes"
                fi
            fi
        done
    fi

    # inetd (서비스명: shell=rsh, login=rlogin, exec=rexec)
    if [ -f /etc/inetd.conf ]; then
        while IFS= read -r line; do
            local svc
            svc=$(echo "$line" | awk '{print $1}')
            _items+=("inetd:$svc")
            _types+=("INETD")
            _active="yes"
        done < <(grep -Ei '^[[:space:]]*(shell|login|exec|rlogin|rsh|rexec)\b' /etc/inetd.conf 2>/dev/null || true)
    fi

    # xinetd
    if [ -d /etc/xinetd.d ]; then
        for svc in rlogin rsh rexec; do
            local cfg="/etc/xinetd.d/$svc"
            if [ -f "$cfg" ] && ! grep -iq 'disable[[:space:]]*=[[:space:]]*yes' "$cfg"; then
                _items+=("xinetd:$svc")
                _types+=("XINETD")
                _active="yes"
            fi
        done
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-21] r-command Service Deactivation"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target: systemd units, /etc/inetd.conf, /etc/xinetd.d/"

    local bf_items=() bf_types=()
    check_rservices bf_items bf_types BF_R_SERVICES_ACTIVE
    VULN_ITEMS=("${bf_items[@]}")
    VULN_TYPES=("${bf_types[@]}")

    if [ "$BF_R_SERVICES_ACTIVE" = "yes" ]; then
        DETECT_STATUS="FAIL"
        for item in "${VULN_ITEMS[@]}"; do
            log_detected "Active r-service: $item"
        done
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "r-command services are active and must be disabled."
    else
        log_ok "Detect status: PASS"
        log_ok "No active r-command services detected."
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

    for i in "${!VULN_ITEMS[@]}"; do
        local type="${VULN_TYPES[$i]}"
        local item="${VULN_ITEMS[$i]}"

        case "$type" in
            SYSTEMD)
                systemctl stop    "$item" 2>/dev/null || true
                systemctl disable "$item" 2>/dev/null || true
                systemctl mask    "$item" 2>/dev/null || true
                log_patched "Stopped/disabled/masked systemd unit: $item"
                ;;
            INETD)
                local svc="${item#inetd:}"
                backup /etc/inetd.conf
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
        if [ -f /etc/inetd.conf ]; then
            systemctl restart openbsd-inetd 2>/dev/null || systemctl restart inetd 2>/dev/null || true
        fi
        if [ -d /etc/xinetd.d ]; then
            systemctl restart xinetd 2>/dev/null || true
        fi
    fi

    # 조치 후 재검증
    local af_items=() af_types=()
    check_rservices af_items af_types AF_R_SERVICES_ACTIVE

    log "\n===================== Remediate Result ======================"
    if [ "$AF_R_SERVICES_ACTIVE" = "no" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "All r-command services have been disabled."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        for item in "${af_items[@]}"; do
            log_detected "Still active: $item"
        done
    fi

    log_info "----------------------------------------------------------------"
    log_info "[Notice] If r-commands (rsh/rlogin/rexec) are required for operations,"
    log_info "  additional security controls must be applied. Refer to [U-17]:"
    log_info "  1) Restrict trusted hosts in /etc/hosts.equiv and ~/.rhosts"
    log_info "     - List only specific hostnames/IPs (no '+' entries)"
    log_info "     - Set file permissions to 600 or less"
    log_info "  2) Use TCP Wrapper (/etc/hosts.allow, /etc/hosts.deny) to"
    log_info "     restrict access to allowed IPs only"
    log_info "  3) Re-enable only the minimum required r-service"
    log_info "----------------------------------------------------------------"
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["CM-7"],
    "check_target": "r-command service activation (rsh/rlogin/rexec via systemd/inetd/xinetd)",
    "discussion": "Good: r-command services (rsh/rlogin/rexec) are disabled or not installed.\\nVulnerable: r-command services are active, enabling unencrypted remote access susceptible to sniffing and spoofing.",
    "check_content": "systemctl is-active rsh.socket rlogin.socket rexec.socket\\ngrep -Ei '^(shell|login|exec|rlogin|rsh|rexec)' /etc/inetd.conf\\ngrep -i 'disable = no' /etc/xinetd.d/{rsh,rlogin,rexec}",
    "fix_text": "systemd) systemctl stop/disable/mask <unit>\\ninetd) Comment out rlogin/rsh/rexec lines in /etc/inetd.conf, restart inetd\\nxinetd) Set 'disable = yes' in /etc/xinetd.d/{rsh,rlogin,rexec}, restart xinetd\\n[If r-commands are required] Refer to U-17: restrict hosts.equiv/~/.rhosts (perm 600, no '+'), apply TCP Wrapper",
    "payload": {
        "severity": "high",
        "port": [512, 513, 514],
        "service": ["rsh", "rlogin", "rexec"],
        "protocol": ["TCP"],
        "threat": ["Sniffing", "Spoofing", "Unauthorized Remote Access"],
        "TTP": ["T1021.004", "T1040"],
        "files_checked": ["/etc/inetd.conf", "/etc/xinetd.d/rsh", "/etc/xinetd.d/rlogin", "/etc/xinetd.d/rexec"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "r_services_active": "$BF_R_SERVICES_ACTIVE"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "r_services_active": "$AF_R_SERVICES_ACTIVE"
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
