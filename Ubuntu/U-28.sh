#!/usr/bin/env bash
set -u

# 1. Initial Settings
TS="$(date +%Y-%m-%dT%H:%M:%S%z)"
SYS_HOSTNAME="$(hostname)"
SYS_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'Unknown')"

DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
BACKUP_DIR="$DIR/backup/U-28"

mkdir -p "$DIR/logs" "$DIR/results" "$BACKUP_DIR"
LOG_FILE="$DIR/logs/U-28.log"
JSON_FILE="$DIR/results/U-28.json"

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
NIS_ACTIVE="no"
DETECT_STATUS="PASS"
REMEDIATE_STATUS="PASS"

# Target NIS Services
TARGET_NIS_SERVICES=(
    "ypserv" "ypbind" "ypxfrd" "rpc.yppasswdd" "rpc.ypupdated" "nis" "nisdomainname"
)

print_header() {
    log_raw "=============================================================================="
    log_raw "                       [U-28] NIS, NIS+ Service Check"
    log_raw "=============================================================================="
    log_info "Target: $SYS_HOSTNAME ($SYS_IP)"
    log_info "Time: $TS"
}

ask_remediate() {
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then return 0
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then return 1
    fi
    log_raw "=============================================================================="
    log_ask "Proceed with remediation (Disable NIS services)? (Y/n): "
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
    NIS_ACTIVE="no"; DETECT_STATUS="PASS"
    VULN_ITEMS=(); VULN_TYPES=()

    for svc in "${TARGET_NIS_SERVICES[@]}"; do
        # 1. Process Check (ps -ef)
        if ps -ef | grep -E "$svc" | grep -v grep >/dev/null 2>&1; then
            VULN_ITEMS+=("process:$svc"); VULN_TYPES+=("PROCESS")
            NIS_ACTIVE="yes"; DETECT_STATUS="FAIL"
        fi

        # 2. Systemd Check
        if have_cmd systemctl; then
            if systemctl list-unit-files "$svc.service" 2>/dev/null | grep -q "$svc.service"; then
                if systemctl is-active "$svc.service" 2>/dev/null | grep -Eq "^(active|activating)"; then
                    VULN_ITEMS+=("$svc.service"); VULN_TYPES+=("SYSTEMD")
                    NIS_ACTIVE="yes"; DETECT_STATUS="FAIL"
                fi
            fi
        fi
    done
}

print_header; detect
INIT_NIS_ACTIVE="$NIS_ACTIVE"; INIT_STATUS="$DETECT_STATUS"

log_raw "============================== Detect Result ==============================="

if [[ "$INIT_STATUS" == "FAIL" ]]; then
    log_detected_fail "Detect Status: FAIL"
    for item in "${VULN_ITEMS[@]}"; do log_detected_fail " - Active NIS Service: $item"; done
    echo ""
    if ask_remediate; then
        echo ""
        
        for i in "${!VULN_ITEMS[@]}"; do
            TYPE="${VULN_TYPES[$i]}"; ITEM="${VULN_ITEMS[$i]}"
            
            # [BACKUP] Save process/service info before killing
            echo "Killing $ITEM" > "$BACKUP_DIR/$ITEM.log"
            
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
        done
        
        echo ""; log_raw "============================= Remediate Result ============================="; sleep 2; detect
        if [[ "$NIS_ACTIVE" == "no" ]]; then REMEDIATE_STATUS="PASS"; log_ok_label "Remediate Status: PASS"; else REMEDIATE_STATUS="FAIL"; log_detected_fail "Remediate Status: FAIL"; fi
    else
        log_info "Remediation Skipped."; REMEDIATE_STATUS="SKIPPED"; NIS_ACTIVE="$INIT_NIS_ACTIVE"
    fi
else
    log_ok_label "Detect Status: PASS"; REMEDIATE_STATUS="PASS"
fi

cat <<EOF > "$JSON_FILE"
{
  "date": "$TS",
  "control_family": ["CM-7"],
  "check_target": "NIS, NIS+ Service Check",
  "discussion": "Vulnerable: Insecure NIS services (ypserv, ypbind, ypxfrd, etc.) are running.\nGood: NIS services are disabled or secure NIS+ is used.",
  "check_content": "Check for active NIS services (ypserv, ypbind, ypxfrd, rpc.yppasswdd, rpc.ypupdated).",
  "fix_text": "Step 1) Stop NIS services.\nStep 2) Disable NIS services from startup.",
  "payload": {
    "severity": "high",
    "port": [],
    "service": ["ypserv", "ypbind", "ypxfrd", "rpc.yppasswdd", "rpc.ypupdated", "nis"],
    "protocol": ["TCP", "UDP"],
    "threat": ["Unauthorized Access", "Information Disclosure", "Privilege Escalation"],
    "TTP": ["T1078", "T1046"],
    "files_checked": ["/usr/lib/systemd/system/ypserv.service", "/usr/lib/systemd/system/ypbind.service"]
  },
  "results": [
    { "phase": "detect", "status": "$INIT_STATUS", "nis_services_active": "$INIT_NIS_ACTIVE" },
    { "phase": "remediate", "status": "$REMEDIATE_STATUS", "nis_services_active": "$NIS_ACTIVE" }
  ]
}
EOF

echo ""; log_raw "=============================================================================="
log_info "Process completed."
log_info "Log saved to: $(realpath "$LOG_FILE")"
log_info "JSON saved to: $(realpath "$JSON_FILE")"
# 백업 폴더가 존재하면 무조건 출력
if [[ -d "$BACKUP_DIR" ]]; then
    log_info "Backups saved to: $(realpath "$BACKUP_DIR")"
fi
log_raw "=============================================================================="
