#!/usr/bin/env bash
set -u

# 1. Initial Settings
TS="$(date +%Y-%m-%dT%H:%M:%S%z)"
SYS_HOSTNAME="$(hostname)"
SYS_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'Unknown')"

DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
BACKUP_DIR="$DIR/backup/U-23"

mkdir -p "$DIR/logs" "$DIR/results" "$BACKUP_DIR"
LOG_FILE="$DIR/logs/U-23.log"
JSON_FILE="$DIR/results/U-23.json"

RESET="\033[0m"; WHITE="\033[37m"; RED="\033[31m"; GREEN="\033[32m"; YELLOW="\033[33m"; CYAN="\033[36m"
BOLD="\033[1m"

log_raw() { echo -e "$*" | tee -a "$LOG_FILE"; }
log_info() { log_raw "${WHITE}[INFO] $*${RESET}"; }
log_detected_fail() { log_raw "${YELLOW}${BOLD}[DETECTED] $*${RESET}"; }
log_ok_label() { log_raw "${GREEN}${BOLD}[OK] $*${RESET}"; }
log_patched() { log_raw "${GREEN}${BOLD}[PATCHED] $*${RESET}"; }
log_backup() { log_raw "${WHITE}[BACKUP] $*${RESET}"; }
log_ask() { echo -ne "${CYAN}${BOLD}$*${RESET}"; }

DOS_SERVICES_ACTIVE="no"
DETECT_STATUS="PASS"
REMEDIATE_STATUS="PASS"

print_header() {
    log_raw "=============================================================================="
    log_raw "              [U-23] DoS Vulnerable Service Deactivation"
    log_raw "=============================================================================="
    log_info "Target: $SYS_HOSTNAME ($SYS_IP)"
    log_info "Time: $TS"
}

ask_remediate() {
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then return 0
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then return 1
    fi
    log_raw "=============================================================================="
    log_ask "Proceed with remediation (Disable DoS services)? (Y/n): "
    read -r ans || true
    echo "$ans" >> "$LOG_FILE"
    log_raw "=============================================================================="
    [[ "${ans:-N}" =~ ^[yY]$ ]]
}

bk() { [[ -e "$1" ]] && cp -a "$1" "$BACKUP_DIR" && log_backup "$1 -> ${BACKUP_DIR}/$(basename "$1").${TS}.bak"; }
have_cmd(){ command -v "$1" >/dev/null 2>&1; }

TARGET_SERVICES=("echo" "discard" "daytime" "chargen")
VULN_ITEMS=(); VULN_TYPES=()

detect() {
    VULN_ITEMS=(); VULN_TYPES=(); DOS_SERVICES_ACTIVE="no"; DETECT_STATUS="PASS"
    if [[ -f /etc/inetd.conf ]]; then for svc in "${TARGET_SERVICES[@]}"; do if grep -Eiq "^[[:space:]]*${svc}\b" /etc/inetd.conf; then VULN_ITEMS+=("inetd:$svc"); VULN_TYPES+=("INETD"); DOS_SERVICES_ACTIVE="yes"; DETECT_STATUS="FAIL"; fi; done; fi
    if [[ -d /etc/xinetd.d ]]; then for svc in "${TARGET_SERVICES[@]}"; do if [[ -f "/etc/xinetd.d/$svc" ]]; then if ! grep -iq "disable[[:space:]]*=[[:space:]]*yes" "/etc/xinetd.d/$svc"; then VULN_ITEMS+=("xinetd:$svc"); VULN_TYPES+=("XINETD"); DOS_SERVICES_ACTIVE="yes"; DETECT_STATUS="FAIL"; fi; fi; done; fi
    if have_cmd systemctl; then for svc in "${TARGET_SERVICES[@]}"; do for unit in "${svc}.socket" "${svc}-stream.socket" "${svc}-dgram.socket" "${svc}.service"; do if systemctl list-unit-files 2>/dev/null | grep -q "^$unit"; then if systemctl is-active "$unit" 2>/dev/null | grep -Eq "^(active|activating)"; then VULN_ITEMS+=("$unit"); VULN_TYPES+=("SYSTEMD"); DOS_SERVICES_ACTIVE="yes"; DETECT_STATUS="FAIL"; fi; fi; done; done; fi
}

print_header; detect
INIT_DOS_ACTIVE="$DOS_SERVICES_ACTIVE"; INIT_STATUS="$DETECT_STATUS"

log_raw "============================== Detect Result ==============================="

if [[ "$INIT_STATUS" == "FAIL" ]]; then
    log_detected_fail "Detect Status: FAIL"
    for item in "${VULN_ITEMS[@]}"; do log_detected_fail " - Active: $item"; done
    echo ""
    if ask_remediate; then
        echo ""
        INETD_MOD=false
        for i in "${!VULN_ITEMS[@]}"; do
            TYPE="${VULN_TYPES[$i]}"; ITEM="${VULN_ITEMS[$i]}"
            if [[ "$TYPE" == "INETD" ]]; then [[ "$INETD_MOD" == "false" ]] && { bk "/etc/inetd.conf"; INETD_MOD=true; }; svc=$(echo "$ITEM" | cut -d: -f2); sed -ri "s/^([[:space:]]*${svc}.*)/#\1/" /etc/inetd.conf; log_patched "Inetd comment: $svc"; fi
            if [[ "$TYPE" == "XINETD" ]]; then svc=$(echo "$ITEM" | cut -d: -f2); cfg="/etc/xinetd.d/$svc"; bk "$cfg"; if grep -iq "disable" "$cfg"; then sed -i 's/disable.*=.*no/disable = yes/g' "$cfg"; else sed -i '/}/i \    disable = yes' "$cfg"; fi; log_patched "Xinetd disable: $svc"; fi
            if [[ "$TYPE" == "SYSTEMD" ]]; then systemctl stop "$ITEM" 2>/dev/null || true; systemctl disable "$ITEM" 2>/dev/null || true; systemctl mask "$ITEM" 2>/dev/null || true; log_patched "Systemd disabled: $ITEM"; fi
        done
        [[ "$INETD_MOD" == "true" ]] && systemctl restart inetd 2>/dev/null || true; [[ -d /etc/xinetd.d ]] && systemctl restart xinetd 2>/dev/null || true; systemctl daemon-reload 2>/dev/null || true
        echo ""; log_raw "============================= Remediate Result ============================="; sleep 2; detect
        if [[ "$DOS_SERVICES_ACTIVE" == "no" ]]; then REMEDIATE_STATUS="PASS"; log_ok_label "Remediate Status: PASS"; else REMEDIATE_STATUS="FAIL"; log_detected_fail "Remediate Status: FAIL"; fi
    else
        log_info "Remediation Skipped."; REMEDIATE_STATUS="SKIPPED"; DOS_SERVICES_ACTIVE="$INIT_DOS_ACTIVE"
    fi
else
    log_ok_label "Detect Status: PASS"; REMEDIATE_STATUS="PASS"
fi

cat <<EOF > "$JSON_FILE"
{
  "date": "$TS",
  "control_family": ["CM-7"],
  "check_target": "DoS Vulnerable Service Deactivation",
  "discussion": "Vulnerable: Simple TCP/UDP services are running.\nGood: echo, discard, daytime, chargen services are disabled.",
  "check_content": "Check for simple services in Inetd, Xinetd, and Systemd.",
  "fix_text": "Step 1) Disable services in configuration files.\nStep 2) Stop systemd units.",
  "payload": {
    "severity": "high",
    "port": [7, 9, 13, 19],
    "service": ["echo", "discard", "daytime", "chargen"],
    "protocol": ["TCP", "UDP"],
    "threat": ["DoS", "Amplification Attack"],
    "TTP": ["T1498"],
    "files_checked": ["/etc/inetd.conf", "/etc/xinetd.d/*"]
  },
  "results": [
    { "phase": "detect", "status": "$INIT_STATUS", "dos_services_active": "$INIT_DOS_ACTIVE" },
    { "phase": "remediate", "status": "$REMEDIATE_STATUS", "dos_services_active": "$DOS_SERVICES_ACTIVE" }
  ]
}
EOF

echo ""; log_raw "=============================================================================="
log_info "Process completed."
log_info "Log saved to: $(realpath "$LOG_FILE")"
log_info "JSON saved to: $(realpath "$JSON_FILE")"
[[ -d "$BACKUP_DIR" ]] && [[ "$(ls -A "$BACKUP_DIR")" ]] && log_info "Backups saved to: $(realpath "$BACKUP_DIR")"
log_raw "=============================================================================="
