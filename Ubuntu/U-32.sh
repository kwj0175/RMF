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
DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_RESTRICT_SETTING="N/A"
AF_RESTRICT_SETTING="N/A"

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

    if ps -ef | grep "sendmail" | grep -v grep > /dev/null 2>&1 || \
       { command -v systemctl > /dev/null 2>&1 && \
         systemctl is-active sendmail.service 2>/dev/null | grep -Eq "^(active|activating)"; }; then
        SENDMAIL_ACTIVE="yes"
        if [ -f "$CONFIG_FILE" ]; then
            if grep -v '^\s*#' "$CONFIG_FILE" | grep -i "PrivacyOptions" | grep -q "$TARGET_OPTION"; then
                BF_RESTRICT_SETTING="restrictqrun is set"
                DETECT_STATUS="PASS"
                MSG="$BF_RESTRICT_SETTING"
            else
                BF_RESTRICT_SETTING="restrictqrun is NOT set"
                DETECT_STATUS="FAIL"
                MSG="$BF_RESTRICT_SETTING"
            fi
        else
            BF_RESTRICT_SETTING="Configuration file missing"
            DETECT_STATUS="FAIL"
            MSG="$BF_RESTRICT_SETTING"
        fi
    else
        SENDMAIL_ACTIVE="no"
        BF_RESTRICT_SETTING="N/A"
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
        AF_RESTRICT_SETTING="$BF_RESTRICT_SETTING"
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

    log_info "NOTE: Restart sendmail to apply changes: systemctl restart sendmail"
    log ""
    log "======================== Remediate Result ========================"

    if grep -v '^\s*#' "$CONFIG_FILE" | grep -i "PrivacyOptions" | grep -q "$TARGET_OPTION"; then
        REMEDIATE_STATUS="PASS"
        AF_RESTRICT_SETTING="restrictqrun is set"
        FINAL_MSG="$AF_RESTRICT_SETTING"
    else
        REMEDIATE_STATUS="FAIL"
        AF_RESTRICT_SETTING="Failed to apply restrictqrun"
        FINAL_MSG="$AF_RESTRICT_SETTING"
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
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6"],
    "check_target": "Restrict sendmail execution by ordinary users (restrictqrun)",
    "discussion": "Good: Sendmail is not running, or PrivacyOptions includes restrictqrun.\\nVulnerable: Ordinary users can run the mail queue (sendmail -q), potentially manipulating mail delivery.",
    "check_content": "grep -i 'PrivacyOptions' /etc/mail/sendmail.cf | grep restrictqrun",
    "fix_text": "Add 'restrictqrun' to PrivacyOptions in /etc/mail/sendmail.cf, then restart sendmail.",
    "payload": {
        "severity": "medium",
        "port": [25],
        "service": ["sendmail"],
        "protocol": ["TCP"],
        "threat": ["Mail queue manipulation by unprivileged users"],
        "TTP": ["T1586"],
        "files_checked": ["$CONFIG_FILE"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "sendmail_active": "$SENDMAIL_ACTIVE",
            "restrictqrun_setting": "$BF_RESTRICT_SETTING"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "sendmail_active": "$SENDMAIL_ACTIVE",
            "restrictqrun_setting": "$AF_RESTRICT_SETTING"
        }
    ]
}
EOF
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ "$BACKUP_MADE" = "yes" ]; then
        log_info "$BACKUP_DIR"
    fi
}

main() {
    init_path
    detect
    remediate
    write_json
}

main