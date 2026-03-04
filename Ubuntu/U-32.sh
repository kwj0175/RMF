#!/bin/bash
# U-32: 일반사용자의 Sendmail 실행 방지 (Restrict Sendmail Execution)

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-32.log"
JSON_FILE="$DIR/results/U-32.json"
BACKUP_DIR="$DIR/backup/U-32"

CONFIG_FILE="/etc/mail/sendmail.cf"
TARGET_OPTION="restrictqrun"

SENDMAIL_ACTIVE="no"
RESTRICT_SETTING="none"
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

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
    mkdir -p "$BACKUP_DIR"
    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    BACKUP_FILE="$BACKUP_DIR/$name"
    if [ -f "$src" ]; then
        cp -p -- "$src" "$BACKUP_FILE"
        log_backup "$src -> $name"
    else
        log_backup "$src no backup"
    fi
}

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
    [ "$(id -u)" -ne 0 ] && { log_error "Root privileges required."; exit 1; }
}

detect() {
    log "================================================================"
    log "      [U-32] Restrict Sendmail execution by ordinary users      "
    log "================================================================"
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    log_info "assessment file: $CONFIG_FILE"
    log ""
    log "========================= Detect Result ========================="

    if pgrep -x "sendmail" > /dev/null; then
        SENDMAIL_ACTIVE="yes"
        if [ -f "$CONFIG_FILE" ]; then
            if grep -v '^\s*#' "$CONFIG_FILE" | grep -i "PrivacyOptions" | grep -q "$TARGET_OPTION"; then
                RESTRICT_SETTING="restrictqrun is set"
                DETECT_STATUS="PASS"
                MSG="$RESTRICT_SETTING"
            else
                RESTRICT_SETTING="restrictqrun is NOT set (Vulnerable)"
                DETECT_STATUS="FAIL"
                MSG="$RESTRICT_SETTING"
            fi
        else
            RESTRICT_SETTING="Configuration file missing"
            DETECT_STATUS="FAIL"
            MSG="$RESTRICT_SETTING"
        fi
    else
        SENDMAIL_ACTIVE="no"
        RESTRICT_SETTING="N/A"
        DETECT_STATUS="PASS"
        MSG="Sendmail service is not active"
    fi

    if [ "$DETECT_STATUS" = "PASS" ]; then
        log_ok "Detect status: PASS"
        log_ok "$MSG"
    else
        log_detected "Detect status: FAIL"
        log_detected "$MSG"
    fi
    log "================================================================="
}

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then 
        REMEDIATE_STATUS="PASS"
        return 0
    fi

    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then
        DO_REMEDIATE="yes"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then
        DO_REMEDIATE="no"
    else
        read -rp "Proceed with remediation? (Y/n): " answer
        case "$answer" in [Yy]|"") DO_REMEDIATE="yes" ;; [Nn]) DO_REMEDIATE="no" ;; *) DO_REMEDIATE="yes" ;; esac
    fi
    
    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Skipped."
        REMEDIATE_STATUS="SKIPPED"
        return 0
    fi

    log "----------------------- Remediation -----------------------"
    backup "$CONFIG_FILE"
    
    if [ -f "$CONFIG_FILE" ]; then
        if grep -v '^\s*#' "$CONFIG_FILE" | grep -qi "PrivacyOptions"; then
            sed -i "/^[^#]*PrivacyOptions/ s/$/,${TARGET_OPTION}/" "$CONFIG_FILE"
        else
            echo "O PrivacyOptions=$TARGET_OPTION" >> "$CONFIG_FILE"
        fi
        log_patched "Applied $TARGET_OPTION to PrivacyOptions"
    else
        log_error "Config file not found. Cannot remediate."
    fi

    systemctl restart sendmail 2>/dev/null
    
    log_info "All remediation actions completed successfully."
    log ""
    log "======================== Remediate Result ========================"

    if grep -v '^\s*#' "$CONFIG_FILE" | grep -i "PrivacyOptions" | grep -q "$TARGET_OPTION"; then
        REMEDIATE_STATUS="PASS"
        FINAL_MSG="restrictqrun option applied"
    else
        REMEDIATE_STATUS="FAIL"
        FINAL_MSG="Failed to apply restrictqrun"
    fi

    if [ "$REMEDIATE_STATUS" = "PASS" ]; then
        log_ok "Remediate status: PASS"
        log_ok "$FINAL_MSG"
    else
        log_detected "Remediate status: FAIL"
        log_detected "$FINAL_MSG"
    fi
    log "=================================================================="
}

write_json() {
    local detect_val=""
    local remediate_val=""

    if [ "$SENDMAIL_ACTIVE" == "no" ]; then
        detect_val="N/A"
        remediate_val="N/A"
    else
        detect_val="$RESTRICT_SETTING"
        if [ "$REMEDIATE_STATUS" == "PASS" ]; then
            remediate_val="Set"
        else
            remediate_val="Not Set"
        fi
    fi

    cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-6"],
  "check_target": "Restrict Sendmail execution by ordinary users",
  "discussion": "Good: The 'restrictqrun' option is set.\\nVulnerable: Ordinary users can execute the mail queue.",
  "check_content": "# grep -i \"PrivacyOptions\" $CONFIG_FILE",
  "fix_text": "Step 1) Open $CONFIG_FILE.\\nStep 2) Add 'restrictqrun' to PrivacyOptions.\\nStep 3) Restart Sendmail service.",
  "payload": {
    "severity": "medium",
    "port": [25],
    "service": ["sendmail"],
    "protocol": ["TCP"],
    "threat": ["Mail Queue Manipulation"],
    "TTP": ["T1586"],
    "files_checked": ["$CONFIG_FILE"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "sendmail_active": "$SENDMAIL_ACTIVE",
      "restrictqrun_setting": "$detect_val"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "sendmail_active": "$SENDMAIL_ACTIVE",
      "restrictqrun_setting": "$remediate_val"
    }
  ]
}
EOF
    log ""
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ -n "$BACKUP_FILE" ]; then log_info "$BACKUP_FILE"; fi || log_info "$BACKUP_DIR no backup"
}

main() {
    init_path
    detect
    remediate
    write_json
}

main