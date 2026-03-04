#!/usr/bin/env bash
set -u

# 1. Initial Settings
TS="$(date +%Y-%m-%dT%H:%M:%S%z)"
SYS_HOSTNAME="$(hostname)"
SYS_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'Unknown')"

DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
BACKUP_DIR="$DIR/backup/U-26"

mkdir -p "$DIR/logs" "$DIR/results" "$BACKUP_DIR"
LOG_FILE="$DIR/logs/U-26.log"
JSON_FILE="$DIR/results/U-26.json"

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
AUTOMOUNT_ACTIVE="no"
AUTOMOUNT_ENABLED="no"
DETECT_STATUS="PASS"
REMEDIATE_STATUS="PASS"

SYSTEMD_UNIT="autofs"
RC_DIR="/etc/rc.d/rc*.d"
SERVICE_REGEX="automount|automountd|autofs"

print_header() {
    log_raw "=============================================================================="
    log_raw "               [U-26] Disable Automount / Autofs Service"
    log_raw "=============================================================================="
    log_info "Target: $SYS_HOSTNAME ($SYS_IP)"
    log_info "Time: $TS"
}

ask_remediate() {
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then return 0
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then return 1
    fi
    log_raw "=============================================================================="
    log_ask "Proceed with remediation (Disable Automount)? (Y/n): "
    read -r ans || true
    echo "$ans" >> "$LOG_FILE"
    log_raw "=============================================================================="
    [[ "${ans:-N}" =~ ^[yY]$ ]]
}

bk() { [[ -e "$1" ]] && cp -a "$1" "$BACKUP_DIR" && log_backup "$1 -> ${BACKUP_DIR}/$(basename "$1").${TS}.bak"; }

detect() {
    AUTOMOUNT_ACTIVE="no"; AUTOMOUNT_ENABLED="no"; DETECT_STATUS="PASS"
    if ps -ef | grep -E "$SERVICE_REGEX" | grep -v grep >/dev/null 2>&1; then AUTOMOUNT_ACTIVE="yes"; fi
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet "$SYSTEMD_UNIT" 2>/dev/null; then AUTOMOUNT_ACTIVE="yes"; fi
        if systemctl is-enabled --quiet "$SYSTEMD_UNIT" 2>/dev/null; then AUTOMOUNT_ENABLED="yes"; fi
    fi
    RC_SCRIPTS=$(ls -al $RC_DIR/* 2>/dev/null | grep -E "$SERVICE_REGEX" || true)
    if [ -n "$RC_SCRIPTS" ]; then AUTOMOUNT_ENABLED="yes"; fi
    if [ "$AUTOMOUNT_ACTIVE" = "yes" ] || [ "$AUTOMOUNT_ENABLED" = "yes" ]; then DETECT_STATUS="FAIL"; fi
}

print_header; detect
INIT_ACTIVE="$AUTOMOUNT_ACTIVE"; INIT_ENABLED="$AUTOMOUNT_ENABLED"; INIT_STATUS="$DETECT_STATUS"

log_raw "============================== Detect Result ==============================="

if [[ "$INIT_STATUS" == "FAIL" ]]; then
    log_detected_fail "Detect Status: FAIL"
    log_raw " - Active: $INIT_ACTIVE"
    log_raw " - Enabled: $INIT_ENABLED"
    echo ""
    if ask_remediate; then
        echo ""
        if [ -n "$RC_SCRIPTS" ]; then for FILE in $(echo "$RC_SCRIPTS" | awk '{print $9}'); do if [ -f "$FILE" ]; then bk "$FILE"; fi; done; fi
        if command -v systemctl >/dev/null 2>&1; then systemctl stop "$SYSTEMD_UNIT" >/dev/null 2>&1; systemctl disable "$SYSTEMD_UNIT" >/dev/null 2>&1; systemctl mask "$SYSTEMD_UNIT" >/dev/null 2>&1; log_patched "Systemd service stopped/disabled/masked: $SYSTEMD_UNIT"; fi
        PIDS=$(ps -ef | grep -E "$SERVICE_REGEX" | grep -v grep | awk '{print $2}')
        if [ -n "$PIDS" ]; then for PID in $PIDS; do kill -9 "$PID" 2>/dev/null; done; log_patched "Killed automount processes: $PIDS"; fi
        if [ -n "$RC_SCRIPTS" ]; then for FILE in $(echo "$RC_SCRIPTS" | awk '{print $9}'); do if [ -f "$FILE" ]; then mv "$FILE" "$(dirname "$FILE")/_$(basename "$FILE")" 2>/dev/null; log_patched "Renamed RC script: $FILE -> _$(basename "$FILE")"; fi; done; fi
        
        echo ""; log_raw "============================= Remediate Result ============================="; sleep 2; detect
        if [[ "$AUTOMOUNT_ACTIVE" == "no" ]] && [[ "$AUTOMOUNT_ENABLED" == "no" ]]; then REMEDIATE_STATUS="PASS"; log_ok_label "Remediate Status: PASS"; else REMEDIATE_STATUS="FAIL"; log_detected_fail "Remediate Status: FAIL"; fi
    else
        log_info "Remediation Skipped."; REMEDIATE_STATUS="SKIPPED"; AUTOMOUNT_ACTIVE="$INIT_ACTIVE"; AUTOMOUNT_ENABLED="$INIT_ENABLED"
    fi
else
    log_ok_label "Detect Status: PASS"; REMEDIATE_STATUS="PASS"
fi

cat <<EOF > "$JSON_FILE"
{
  "date": "$TS",
  "control_family": ["CM-7"],
  "check_target": "Disable Automount Service",
  "discussion": "Vulnerable: Automount service (autofs) is running.\nGood: Automount service is disabled.",
  "check_content": "Check if automount/autofs service or processes are active.",
  "fix_text": "Step 1) Stop autofs service.\nStep 2) Disable autofs service from startup.",
  "payload": {
    "severity": "medium",
    "port": [],
    "service": ["automount", "autofs"],
    "protocol": [],
    "threat": ["Unauthorized Mounting", "Privilege Escalation"],
    "TTP": ["T1098"],
    "files_checked": ["/etc/rc.d/rc*.d/*", "/usr/lib/systemd/system/autofs.service"]
  },
  "results": [
    { "phase": "detect", "status": "$INIT_STATUS", "automount_active": "$INIT_ACTIVE", "automount_enabled": "$INIT_ENABLED" },
    { "phase": "remediate", "status": "$REMEDIATE_STATUS", "automount_active": "$AUTOMOUNT_ACTIVE", "automount_enabled": "$AUTOMOUNT_ENABLED" }
  ]
}
EOF

echo ""; log_raw "=============================================================================="
log_info "Process completed."
log_info "Log saved to: $(realpath "$LOG_FILE")"
log_info "JSON saved to: $(realpath "$JSON_FILE")"
[[ -d "$BACKUP_DIR" ]] && [[ "$(ls -A "$BACKUP_DIR")" ]] && log_info "Backups saved to: $(realpath "$BACKUP_DIR")"
log_raw "=============================================================================="
