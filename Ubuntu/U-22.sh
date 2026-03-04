#!/usr/bin/env bash
set -u

# 1. Initial Settings
TS="$(date +%Y-%m-%dT%H:%M:%S%z)"
SYS_HOSTNAME="$(hostname)"
SYS_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'Unknown')"

DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
BACKUP_DIR="$DIR/backup/U-22"

mkdir -p "$DIR/logs" "$DIR/results" "$BACKUP_DIR"
LOG_FILE="$DIR/logs/U-22.log"
JSON_FILE="$DIR/results/U-22.json"

RESET="\033[0m"; WHITE="\033[37m"; RED="\033[31m"; GREEN="\033[32m"; YELLOW="\033[33m"; CYAN="\033[36m"
BOLD="\033[1m"

log_raw() { echo -e "$*" | tee -a "$LOG_FILE"; }
log_info() { log_raw "${WHITE}[INFO] $*${RESET}"; }
log_detected_fail() { log_raw "${YELLOW}${BOLD}[DETECTED] $*${RESET}"; }
log_ok_label() { log_raw "${GREEN}${BOLD}[OK] $*${RESET}"; }
log_patched() { log_raw "${GREEN}${BOLD}[PATCHED] $*${RESET}"; }
log_backup() { log_raw "${WHITE}[BACKUP] $*${RESET}"; }
log_ask() { echo -ne "${CYAN}${BOLD}$*${RESET}"; }

ask_remediate() {
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then return 0
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then return 1
    fi
    log_raw "=============================================================================="
    log_ask "Proceed with remediation (Change owner to root, permissions to 640)? (Y/n): "
    read -r ans || true
    echo "$ans" >> "$LOG_FILE"
    log_raw "=============================================================================="
    [[ "${ans:-N}" =~ ^[yY]$ ]]
}

bk() { [[ -e "$1" ]] && cp -a "$1" "$BACKUP_DIR" && log_backup "$1 -> ${BACKUP_DIR}/$(basename "$1").${TS}.bak"; }

DETECT_STATUS="PASS"
REMEDIATE_STATUS="PASS"
VULN_ITEMS=()
VULN_TYPES=()
BF_VULN_JSON="[]"

TARGET_FILES=(
    "/etc/crontab"
    "/etc/cron.hourly"
    "/etc/cron.daily"
    "/etc/cron.weekly"
    "/etc/cron.monthly"
    "/etc/cron.d"
    "/etc/cron.allow"
    "/etc/cron.deny"
    "/var/spool/cron"
)

detect() {
    DETECT_STATUS="PASS"
    VULN_ITEMS=(); VULN_TYPES=()

    for file in "${TARGET_FILES[@]}"; do
        if [[ -e "$file" ]]; then
            owner=$(stat -c "%U" "$file")
            perms=$(stat -c "%a" "$file")
            
            # 소유자가 root가 아니거나, 권한이 640(디렉터리는 750) 초과인 경우
            is_vuln="false"
            if [[ "$owner" != "root" ]]; then is_vuln="true"; fi
            
            if [[ -d "$file" ]]; then
                if [[ "$perms" -gt 750 ]]; then is_vuln="true"; fi
            else
                if [[ "$perms" -gt 640 ]]; then is_vuln="true"; fi
            fi

            if [[ "$is_vuln" == "true" ]]; then
                VULN_ITEMS+=("$file")
                VULN_TYPES+=("$owner:$perms")
                DETECT_STATUS="FAIL"
            fi
        fi
    done
}

log_raw "=============================================================================="
log_raw "            [U-22] cron/crond File Ownership and Permissions Check"
log_raw "=============================================================================="
log_info "Target: $SYS_HOSTNAME ($SYS_IP) | Time: $TS"

detect
INIT_STATUS="$DETECT_STATUS"

# BF 근거 JSON 빌드
BF_VULN_JSON="["
for i in "${!VULN_ITEMS[@]}"; do
    [ $i -gt 0 ] && BF_VULN_JSON+=","
    BF_VULN_JSON+="{\"path\":\"${VULN_ITEMS[$i]}\",\"current_owner_perm\":\"${VULN_TYPES[$i]}\"}"
done
BF_VULN_JSON+="]"

log_raw "============================== Detect Result ==============================="
if [[ "$INIT_STATUS" == "FAIL" ]]; then
    log_detected_fail "Detect Status: FAIL"
    for i in "${!VULN_ITEMS[@]}"; do 
        log_detected_fail " - Vulnerable File: ${VULN_ITEMS[$i]} (Current: ${VULN_TYPES[$i]})"
    done
    echo ""
    
    if ask_remediate; then
        echo ""
        # 배열 인덱싱 버그 수정 완료 (!VULN_ITEMS[@] 사용)
        for i in "${!VULN_ITEMS[@]}"; do
            ITEM="${VULN_ITEMS[$i]}"
            bk "$ITEM"
            
            chown root:root "$ITEM" 2>/dev/null
            if [[ -d "$ITEM" ]]; then
                chmod 750 "$ITEM" 2>/dev/null
            else
                chmod 640 "$ITEM" 2>/dev/null
            fi
            log_patched "Fixed ownership/permissions for: $ITEM"
        done
        
        echo ""; log_raw "============================= Remediate Result ============================="; sleep 1; detect
        if [[ "${#VULN_ITEMS[@]}" -eq 0 ]]; then REMEDIATE_STATUS="PASS"; log_ok_label "Remediate Status: PASS"; else REMEDIATE_STATUS="FAIL"; log_detected_fail "Remediate Status: FAIL"; fi
    else
        log_info "Remediation Skipped."; REMEDIATE_STATUS="SKIPPED"
    fi
else
    log_ok_label "Detect Status: PASS"; REMEDIATE_STATUS="PASS"
fi

cat <<EOF > "$JSON_FILE"
{
  "date": "$TS",
  "control_family": ["AC-6", "SC-28"],
  "check_target": "cron related files permissions",
  "discussion": "Good: cron files are owned by root and permissions are <= 640.\nVulnerable: cron files have weak permissions or non-root owner.",
  "check_content": "Check ownership and permissions for /etc/crontab, /etc/cron.*, /var/spool/cron.",
  "fix_text": "Change owner to root (chown root) and permissions to 640 or 750 (chmod 640).",
  "payload": {
    "severity": "high",
    "files_checked": ["/etc/crontab", "/etc/cron.*", "/var/spool/cron"]
  },
  "results": [
    { "phase": "detect", "status": "$INIT_STATUS", "BF_vuln_files": $BF_VULN_JSON },
    { "phase": "remediate", "status": "$REMEDIATE_STATUS" }
  ]
}
EOF

echo ""; log_raw "=============================================================================="
log_info "Process completed. Log: $LOG_FILE | JSON: $JSON_FILE"
[[ -d "$BACKUP_DIR" ]] && log_info "Backups saved to: $BACKUP_DIR"
log_raw "=============================================================================="

