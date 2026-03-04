#!/usr/bin/env bash
set -u

# 1. Initial Settings
TS="$(date +%Y-%m-%dT%H:%M:%S%z)"
SYS_HOSTNAME="$(hostname)"
SYS_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'Unknown')"

DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
BACKUP_DIR="$DIR/backup/U-29"

mkdir -p "$DIR/logs" "$DIR/results" "$BACKUP_DIR"
LOG_FILE="$DIR/logs/U-29.log"
JSON_FILE="$DIR/results/U-29.json"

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
SERVICE_ACTIVE="no"
DETECT_STATUS="PASS"
REMEDIATE_STATUS="PASS"

# Target Services
TARGET_SERVICES=("tftp" "talk" "ntalk")
TARGET_UNITS=("tftp" "tftpd" "talk" "ntalk" "tftp.socket" "tftpd.socket" "talk.socket" "ntalk.socket")

print_header() {
    log_raw "=============================================================================="
    log_raw "               [U-29] tftp, talk, ntalk Service Deactivation"
    log_raw "=============================================================================="
    log_info "Target: $SYS_HOSTNAME ($SYS_IP)"
    log_info "Time: $TS"
}

ask_remediate() {
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then return 0
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then return 1
    fi
    log_raw "=============================================================================="
    log_ask "Proceed with remediation (Disable tftp/talk/ntalk)? (Y/n): "
    read -r ans || true
    echo "$ans" >> "$LOG_FILE"
    log_raw "=============================================================================="
    [[ "${ans:-N}" =~ ^[yY]$ ]]
}

bk() { [[ -e "$1" ]] && cp -a "$1" "$BACKUP_DIR" && log_backup "$1 -> ${BACKUP_DIR}/$(basename "$1").${TS}.bak"; }
have_cmd(){ command -v "$1" >/dev/null 2>&1; }

VULN_ITEMS=()
VULN_TYPES=()

detect() {
    SERVICE_ACTIVE="no"; DETECT_STATUS="PASS"
    VULN_ITEMS=(); VULN_TYPES=()

    # 1. Process Check
    for svc in "${TARGET_SERVICES[@]}"; do
        if ps -ef | grep -E "$svc" | grep -v grep >/dev/null 2>&1; then
            VULN_ITEMS+=("process:$svc"); VULN_TYPES+=("PROCESS")
            SERVICE_ACTIVE="yes"; DETECT_STATUS="FAIL"
        fi
    done

    # 2. Systemd Check
    if have_cmd systemctl; then
        for unit in "${TARGET_UNITS[@]}"; do
            if systemctl list-unit-files "$unit.service" 2>/dev/null | grep -q "$unit.service"; then
                if systemctl is-active "$unit.service" 2>/dev/null | grep -Eq "^(active|activating)"; then
                    VULN_ITEMS+=("$unit.service"); VULN_TYPES+=("SYSTEMD")
                    SERVICE_ACTIVE="yes"; DETECT_STATUS="FAIL"
                fi
            fi
            # Check sockets
             if systemctl list-unit-files "$unit" 2>/dev/null | grep -q "$unit"; then
                if systemctl is-active "$unit" 2>/dev/null | grep -Eq "^(active|activating)"; then
                    VULN_ITEMS+=("$unit"); VULN_TYPES+=("SYSTEMD")
                    SERVICE_ACTIVE="yes"; DETECT_STATUS="FAIL"
                fi
            fi
        done
    fi

    # 3. Inetd Check
    if [[ -f /etc/inetd.conf ]]; then
        if grep -vE "^#|^$" /etc/inetd.conf | grep -Eiq "tftp|talk|ntalk"; then
            while read -r line; do
                svc=$(echo "$line" | awk '{print $1}')
                VULN_ITEMS+=("inetd:$svc"); VULN_TYPES+=("INETD")
                SERVICE_ACTIVE="yes"; DETECT_STATUS="FAIL"
            done < <(grep -vE "^#|^$" /etc/inetd.conf | grep -Ei "tftp|talk|ntalk")
        fi
    fi

    # 4. Xinetd Check
    if [[ -d /etc/xinetd.d ]]; then
        for svc in tftp talk ntalk; do
            if [[ -f "/etc/xinetd.d/$svc" ]]; then
                if ! grep -iq "disable[[:space:]]*=[[:space:]]*yes" "/etc/xinetd.d/$svc"; then
                    VULN_ITEMS+=("xinetd:$svc"); VULN_TYPES+=("XINETD")
                    SERVICE_ACTIVE="yes"; DETECT_STATUS="FAIL"
                fi
            fi
        done
    fi
}

print_header; detect
INIT_ACTIVE="$SERVICE_ACTIVE"; INIT_STATUS="$DETECT_STATUS"

log_raw "============================== Detect Result ==============================="

if [[ "$INIT_STATUS" == "FAIL" ]]; then
    log_detected_fail "Detect Status: FAIL"
    for item in "${VULN_ITEMS[@]}"; do log_detected_fail " - Active Service: $item"; done
    echo ""
    if ask_remediate; then
        echo ""
        INETD_MOD=false
        
        for i in "${!VULN_ITEMS[@]}"; do
            TYPE="${VULN_TYPES[$i]}"; ITEM="${VULN_ITEMS[$i]}"
            
            # Backup before action
            if [[ "$TYPE" == "PROCESS" ]]; then
                svc=$(echo "$ITEM" | cut -d: -f2)
                ps -ef | grep "$svc" >> "$BACKUP_DIR/process_list.bak"
                pkill -9 -f "$svc" 2>/dev/null || true
                log_patched "Killed process: $svc"
            fi

            if [[ "$TYPE" == "SYSTEMD" ]]; then 
                systemctl status "$ITEM" >> "$BACKUP_DIR/systemd_status.bak" 2>&1
                systemctl stop "$ITEM" 2>/dev/null || true
                systemctl disable "$ITEM" 2>/dev/null || true
                systemctl mask "$ITEM" 2>/dev/null || true
                log_patched "Systemd stopped/disabled/masked: $ITEM"
            fi

            if [[ "$TYPE" == "INETD" ]]; then
                [[ "$INETD_MOD" == "false" ]] && { bk "/etc/inetd.conf"; INETD_MOD=true; }; 
                svc=$(echo "$ITEM" | cut -d: -f2)
                sed -ri "s/^([[:space:]]*$svc)/#\1/g" /etc/inetd.conf
                log_patched "Inetd commented: $svc"
            fi

            if [[ "$TYPE" == "XINETD" ]]; then
                svc=$(echo "$ITEM" | cut -d: -f2); cfg="/etc/xinetd.d/$svc"
                bk "$cfg"
                if grep -iq "disable" "$cfg"; then sed -i 's/disable.*=.*no/disable = yes/g' "$cfg"; else sed -i '/}/i \    disable = yes' "$cfg"; fi
                log_patched "Xinetd disabled: $svc"
            fi
        done
        
        [[ "$INETD_MOD" == "true" ]] && { systemctl restart inetd 2>/dev/null || true; }
        [[ -d /etc/xinetd.d ]] && { systemctl restart xinetd 2>/dev/null || true; }
        
        echo ""; log_raw "============================= Remediate Result ============================="; sleep 2; detect
        if [[ "$SERVICE_ACTIVE" == "no" ]]; then REMEDIATE_STATUS="PASS"; log_ok_label "Remediate Status: PASS"; else REMEDIATE_STATUS="FAIL"; log_detected_fail "Remediate Status: FAIL"; fi
    else
        log_info "Remediation Skipped."; REMEDIATE_STATUS="SKIPPED"; SERVICE_ACTIVE="$INIT_ACTIVE"
    fi
else
    log_ok_label "Detect Status: PASS"; REMEDIATE_STATUS="PASS"
fi

cat <<EOF > "$JSON_FILE"
{
  "date": "$TS",
  "control_family": ["SC-7", "AC-4"],
  "check_target": "tftp, talk, ntalk Service Deactivation",
  "discussion": "Vulnerable: tftp, talk, or ntalk services are active. These services are insecure and can be exploited.\nGood: These services are disabled.",
  "check_content": "Check for active tftp, talk, ntalk services in Process, Systemd, Inetd, and Xinetd.",
  "fix_text": "Step 1) Stop and disable tftp, talk, ntalk services.\nStep 2) Remove related packages if not needed.",
  "payload": {
    "severity": "high",
    "port": [69, 517, 518],
    "service": ["tftp", "talk", "ntalk"],
    "protocol": ["UDP"],
    "threat": ["Unauthorized Access", "Information Leakage", "DoS"],
    "TTP": ["T1046", "T1078"],
    "files_checked": ["/etc/inetd.conf", "/etc/xinetd.d/*"]
  },
  "results": [
    { "phase": "detect", "status": "$INIT_STATUS", "services_active": "$INIT_ACTIVE" },
    { "phase": "remediate", "status": "$REMEDIATE_STATUS", "services_active": "$SERVICE_ACTIVE" }
  ]
}
EOF

echo ""; log_raw "=============================================================================="
log_info "Process completed."
log_info "Log saved to: $(realpath "$LOG_FILE")"
log_info "JSON saved to: $(realpath "$JSON_FILE")"
# 무조건 백업 경로 출력
if [[ -d "$BACKUP_DIR" ]]; then
    log_info "Backups saved to: $(realpath "$BACKUP_DIR")"
fi
log_raw "=============================================================================="
