#!/usr/bin/env bash
set -u

# 1. Initial Settings
TS="$(date +%Y-%m-%dT%H:%M:%S%z)"
SYS_HOSTNAME="$(hostname)"
SYS_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'Unknown')"

DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
BACKUP_DIR="$DIR/backup/U-25"

mkdir -p "$DIR/logs" "$DIR/results" "$BACKUP_DIR"
LOG_FILE="$DIR/logs/U-25.log"
JSON_FILE="$DIR/results/U-25.json"

RESET="\033[0m"; WHITE="\033[37m"; RED="\033[31m"; GREEN="\033[32m"; YELLOW="\033[33m"; CYAN="\033[36m"
BOLD="\033[1m"

log_raw() { echo -e "$*" | tee -a "$LOG_FILE"; }
log_info() { log_raw "${WHITE}[INFO] $*${RESET}"; }
log_detected_fail() { log_raw "${YELLOW}${BOLD}[DETECTED] $*${RESET}"; }
log_ok_label() { log_raw "${GREEN}${BOLD}[OK] $*${RESET}"; }
log_patched() { log_raw "${GREEN}${BOLD}[PATCHED] $*${RESET}"; }
log_backup() { log_raw "${WHITE}[BACKUP] $*${RESET}"; }
log_ask() { echo -ne "${CYAN}${BOLD}$*${RESET}"; }

NFS_ACTIVE="no"
WILDCARD_EXPOSURE="no"
DETECT_STATUS="PASS"
REMEDIATE_STATUS="PASS"

print_header() {
    log_raw "=============================================================================="
    log_raw "                     [U-25] NFS Access Control"
    log_raw "=============================================================================="
    log_info "Target: $SYS_HOSTNAME ($SYS_IP)"
    log_info "Time: $TS"
}

ask_remediate() {
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then return 0
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then return 1
    fi
    log_raw "=============================================================================="
    log_ask "Proceed with remediation (Restrict NFS Access)? (Y/n): "
    read -r ans || true
    echo "$ans" >> "$LOG_FILE"
    log_raw "=============================================================================="
    [[ "${ans:-N}" =~ ^[yY]$ ]]
}

bk() { [[ -e "$1" ]] && cp -a "$1" "$BACKUP_DIR" && log_backup "$1 -> ${BACKUP_DIR}/$(basename "$1").${TS}.bak"; }

EXPORTS_FILE="/etc/exports"

detect() {
    NFS_ACTIVE="no"; WILDCARD_EXPOSURE="no"; DETECT_STATUS="PASS"
    if pgrep -f "nfsd|mountd|statd|rpcbind" >/dev/null 2>&1; then NFS_ACTIVE="yes"; fi
    if [[ -f "$EXPORTS_FILE" ]]; then
        if grep -vE "^[[:space:]]*#" "$EXPORTS_FILE" | grep -qE "(^|[[:space:]])\*(\(|[[:space:]]|$)"; then
            WILDCARD_EXPOSURE="yes"; DETECT_STATUS="FAIL"
        fi
    fi
}

print_header; detect
INIT_NFS_ACTIVE="$NFS_ACTIVE"; INIT_WILDCARD_EXPOSURE="$WILDCARD_EXPOSURE"; INIT_STATUS="$DETECT_STATUS"

log_raw "============================== Detect Result ==============================="

if [[ "$INIT_STATUS" == "FAIL" ]]; then
    log_detected_fail "Detect Status: FAIL"
    log_raw " - NFS Service Active: $INIT_NFS_ACTIVE"
    log_raw " - Wildcard (*) in exports: $INIT_WILDCARD_EXPOSURE"
    echo ""
    if ask_remediate; then
        echo ""
        bk "$EXPORTS_FILE"
        TMP_FILE=$(mktemp)
        awk '{ if ($0 !~ /^[[:space:]]*#/ && $0 != "") { if ($0 ~ /(^|[[:space:]])\*(\(|[[:space:]]|$)/) { print "# " $0 "  # Commented by U-25 Script" } else { print $0 } } else { print $0 } }' "$EXPORTS_FILE" > "$TMP_FILE"
        mv "$TMP_FILE" "$EXPORTS_FILE"; chmod 644 "$EXPORTS_FILE"
        log_patched "Commented out wildcard entries in $EXPORTS_FILE"
        if command -v exportfs >/dev/null 2>&1; then exportfs -ra >/dev/null 2>&1; log_info "Applied changes (exportfs -ra)"; elif command -v systemctl >/dev/null 2>&1; then systemctl reload nfs-server >/dev/null 2>&1 || systemctl restart nfs-server >/dev/null 2>&1; log_info "Reloaded NFS service"; fi
        echo ""; log_raw "============================= Remediate Result ============================="; sleep 2; detect
        if [[ "$WILDCARD_EXPOSURE" == "no" ]]; then REMEDIATE_STATUS="PASS"; log_ok_label "Remediate Status: PASS"; else REMEDIATE_STATUS="FAIL"; log_detected_fail "Remediate Status: FAIL"; fi
    else
        log_info "Remediation Skipped."; REMEDIATE_STATUS="SKIPPED"; NFS_ACTIVE="$INIT_NFS_ACTIVE"; WILDCARD_EXPOSURE="$INIT_WILDCARD_EXPOSURE"
    fi
else
    log_ok_label "Detect Status: PASS"; REMEDIATE_STATUS="PASS"
fi

cat <<EOF > "$JSON_FILE"
{
  "date": "$TS",
  "control_family": ["AC-3"],
  "check_target": "NFS Access Control",
  "discussion": "Vulnerable: NFS service is running and /etc/exports contains '*' (everyone) permission.\nGood: Access restricted to specific hosts.",
  "check_content": "Check for '*' in /etc/exports.",
  "fix_text": "Step 1) Remove wildcard entries in /etc/exports.\nStep 2) Apply changes (exportfs -ra).",
  "payload": {
    "severity": "high",
    "port": [111, 2049],
    "service": ["nfs", "rpcbind", "mountd"],
    "protocol": ["TCP", "UDP"],
    "threat": ["Unauthorized access"],
    "TTP": ["T1135"],
    "files_checked": ["/etc/exports"]
  },
  "results": [
    { "phase": "detect", "status": "$INIT_STATUS", "nfs_service_active": "$INIT_NFS_ACTIVE", "wildcard_exposure": "$INIT_WILDCARD_EXPOSURE" },
    { "phase": "remediate", "status": "$REMEDIATE_STATUS", "nfs_service_active": "$NFS_ACTIVE", "wildcard_exposure": "$WILDCARD_EXPOSURE" }
  ]
}
EOF

echo ""; log_raw "=============================================================================="
log_info "Process completed."
log_info "Log saved to: $(realpath "$LOG_FILE")"
log_info "JSON saved to: $(realpath "$JSON_FILE")"
[[ -d "$BACKUP_DIR" ]] && [[ "$(ls -A "$BACKUP_DIR")" ]] && log_info "Backups saved to: $(realpath "$BACKUP_DIR")"
log_raw "=============================================================================="
