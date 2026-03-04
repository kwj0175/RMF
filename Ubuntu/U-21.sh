#!/usr/bin/env bash
set -u

# 1. Initial Settings
TS="$(date +%Y-%m-%dT%H:%M:%S%z)"
SYS_HOSTNAME="$(hostname)"
SYS_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'Unknown')"

DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
BACKUP_DIR="$DIR/backup/U-21"

mkdir -p "$DIR/logs" "$DIR/results" "$BACKUP_DIR"
LOG_FILE="$DIR/logs/U-21.log"
JSON_FILE="$DIR/results/U-21.json"

RESET="\033[0m"; WHITE="\033[37m"; RED="\033[31m"; GREEN="\033[32m"; YELLOW="\033[33m"; CYAN="\033[36m"
BOLD="\033[1m"

log_raw() { echo -e "$*" | tee -a "$LOG_FILE"; }
log_info() { log_raw "${WHITE}[INFO] $*${RESET}"; }
log_detected_fail() { log_raw "${YELLOW}${BOLD}[DETECTED] $*${RESET}"; }
log_ok_label() { log_raw "${GREEN}${BOLD}[OK] $*${RESET}"; }
log_patched() { log_raw "${GREEN}${BOLD}[PATCHED] $*${RESET}"; }
log_backup() { log_raw "${WHITE}[BACKUP] $*${RESET}"; }
log_ask() { echo -ne "${CYAN}${BOLD}$*${RESET}"; }

# State Variables
R_SERVICES_ACTIVE="no"
DETECT_STATUS="PASS"
REMEDIATE_STATUS="PASS"

print_header() {
    log_raw "=============================================================================="
    log_raw "                  [U-21] r-command Service Deactivation"
    log_raw "=============================================================================="
    log_info "Target: $SYS_HOSTNAME ($SYS_IP)"
    log_info "Time: $TS"
}

ask_remediate() {
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then return 0
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then return 1
    fi
    log_raw "=============================================================================="
    log_ask "Proceed with remediation (Disable r-services)? (Y/n): "
    read -r ans || true
    echo "$ans" >> "$LOG_FILE"
    log_raw "=============================================================================="
    [[ "${ans:-N}" =~ ^[yY]$ ]]
}

bk() { [[ -e "$1" ]] && cp -a "$1" "$BACKUP_DIR" && log_backup "$1 -> ${BACKUP_DIR}/$(basename "$1").${TS}.bak"; }
have_cmd(){ command -v "$1" >/dev/null 2>&1; }

VULN_ITEMS=(); VULN_TYPES=()

detect() {
    VULN_ITEMS=(); VULN_TYPES=()
    R_SERVICES_ACTIVE="no"
    DETECT_STATUS="PASS"

    if have_cmd systemctl; then
        UNITS=(rlogin.socket rexec.socket rsh.socket rlogin.service rexec.service rsh.service)
        for u in "${UNITS[@]}"; do
            if systemctl list-unit-files 2>/dev/null | grep -q "^$u"; then
                if systemctl is-active "$u" 2>/dev/null | grep -Eq "^(active|activating)"; then
                    VULN_ITEMS+=("$u"); VULN_TYPES+=("SYSTEMD")
                    R_SERVICES_ACTIVE="yes"; DETECT_STATUS="FAIL"
                fi
            fi
        done
    fi
    if [[ -f /etc/inetd.conf ]]; then
        if grep -Eiq '^[[:space:]]*(rlogin|rsh|rexec)\b' /etc/inetd.conf; then
            while read -r line; do
                svc=$(echo "$line" | awk '{print $1}')
                VULN_ITEMS+=("inetd:$svc"); VULN_TYPES+=("INETD")
                R_SERVICES_ACTIVE="yes"; DETECT_STATUS="FAIL"
            done < <(grep -Ei '^[[:space:]]*(rlogin|rsh|rexec)\b' /etc/inetd.conf)
        fi
    fi
    if [[ -d /etc/xinetd.d ]]; then
        for svc in rlogin rsh rexec; do
            if [[ -f "/etc/xinetd.d/$svc" ]]; then
                if ! grep -iq "disable[[:space:]]*=[[:space:]]*yes" "/etc/xinetd.d/$svc"; then
                    VULN_ITEMS+=("xinetd:$svc"); VULN_TYPES+=("XINETD")
                    R_SERVICES_ACTIVE="yes"; DETECT_STATUS="FAIL"
                fi
            fi
        done
    fi
}

print_header; detect
INIT_R_ACTIVE="$R_SERVICES_ACTIVE"; INIT_STATUS="$DETECT_STATUS"

log_raw "============================== Detect Result ==============================="

if [[ "$INIT_STATUS" == "FAIL" ]]; then
    log_detected_fail "Detect Status: FAIL"
    for item in "${VULN_ITEMS[@]}"; do log_detected_fail " - Active: $item"; done
    echo ""
    if ask_remediate; then
        echo ""
        for i in "${!VULN_ITEMS[@]}"; do
            TYPE="${VULN_TYPES[$i]}"; ITEM="${VULN_ITEMS[$i]}"
            case "$TYPE" in
                SYSTEMD) systemctl stop "$ITEM" 2>/dev/null || true; systemctl disable "$ITEM" 2>/dev/null || true; systemctl mask "$ITEM" 2>/dev/null || true; log_patched "Systemd: $ITEM";;
                INETD) bk "/etc/inetd.conf"; svc=$(echo "$ITEM" | cut -d: -f2); sed -ri "s/^([[:space:]]*$svc)/#\1/" /etc/inetd.conf; log_patched "Inetd: $svc";;
                XINETD) svc=$(echo "$ITEM" | cut -d: -f2); cfg="/etc/xinetd.d/$svc"; bk "$cfg"; if grep -iq "disable" "$cfg"; then sed -i 's/disable[[:space:]]*=[[:space:]]*no/disable = yes/g' "$cfg"; else sed -i '/}/i \    disable = yes' "$cfg"; fi; log_patched "Xinetd: $svc";;
            esac
        done
        if have_cmd systemctl; then systemctl daemon-reload >/dev/null 2>&1 || true; [[ -f /etc/inetd.conf ]] && systemctl restart inetd >/dev/null 2>&1 || true; [[ -d /etc/xinetd.d ]] && systemctl restart xinetd >/dev/null 2>&1 || true; fi
        
        echo ""; log_raw "============================= Remediate Result ============================="; sleep 2; detect
        if [[ "$R_SERVICES_ACTIVE" == "no" ]]; then REMEDIATE_STATUS="PASS"; log_ok_label "Remediate Status: PASS"; else REMEDIATE_STATUS="FAIL"; log_detected_fail "Remediate Status: FAIL"; fi
    else
        log_info "Remediation Skipped."; REMEDIATE_STATUS="SKIPPED"; R_SERVICES_ACTIVE="$INIT_R_ACTIVE"
    fi
else
    log_ok_label "Detect Status: PASS"; REMEDIATE_STATUS="PASS"
fi

cat <<EOF > "$JSON_FILE"
{
  "date": "$TS",
  "control_family": ["CM-7"],
  "check_target": "r-command Service Deactivation",
  "discussion": "Vulnerable: Using r-commands allows unencrypted data transmission.\nGood: Use SSH instead of r-commands.",
  "check_content": "Check for active r-services in Systemd, Inetd, and Xinetd.",
  "fix_text": "Step 1) Stop and disable r-services.\nStep 2) Remove related packages.",
  "payload": {
    "severity": "high",
    "port": [512, 513, 514],
    "service": ["rsh", "rlogin", "rexec"],
    "protocol": ["TCP"],
    "threat": ["Sniffing", "Spoofing"],
    "TTP": ["T1021.001"],
    "files_checked": ["/etc/inetd.conf", "/etc/xinetd.d/*"]
  },
  "results": [
    { "phase": "detect", "status": "$INIT_STATUS", "r_services_active": "$INIT_R_ACTIVE" },
    { "phase": "remediate", "status": "$REMEDIATE_STATUS", "r_services_active": "$R_SERVICES_ACTIVE" }
  ]
}
EOF

echo ""; log_raw "=============================================================================="
log_info "Process completed."
log_info "Log saved to: $(realpath "$LOG_FILE")"
log_info "JSON saved to: $(realpath "$JSON_FILE")"
[[ -d "$BACKUP_DIR" ]] && [[ "$(ls -A "$BACKUP_DIR")" ]] && log_info "Backups saved to: $(realpath "$BACKUP_DIR")"
log_raw "=============================================================================="
