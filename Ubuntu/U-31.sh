#!/bin/bash
# U-31: 스팸 메일 릴레이 제한 (Sendmail Relay Restriction)

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-31.log"
JSON_FILE="$DIR/results/U-31.json"
BACKUP_DIR="$DIR/backup/U-31"

ACCESS_FILE="/etc/mail/access"
SENDMAIL_CF="/etc/mail/sendmail.cf"

SENDMAIL_ACTIVE="no"
DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_RELAY_SETTING="N/A"
AF_RELAY_SETTING="N/A"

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
    log "           [U-31] Sendmail Spam Relay Restriction               "
    log "================================================================"
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    log_info "assessment files: $ACCESS_FILE, $SENDMAIL_CF"
    log ""
    log "========================= Detect Result ========================="


    if ps -ef | grep "sendmail" | grep -v grep > /dev/null 2>&1 || \
       { command -v systemctl > /dev/null 2>&1 && \
         systemctl is-active sendmail.service 2>/dev/null | grep -Eq "^(active|activating)"; }; then
        SENDMAIL_ACTIVE="yes"
        
        if [ ! -f "$SENDMAIL_CF" ]; then
            RELAY_SETTING="sendmail.cf file missing"
            DETECT_STATUS="FAIL"
            MSG="$RELAY_SETTING"
        elif [ ! -f "$ACCESS_FILE" ]; then
            RELAY_SETTING="Access file missing"
            DETECT_STATUS="FAIL"
            MSG="$RELAY_SETTING"
        else
            if grep -E "^[^#]*\*[[:space:]]+RELAY" "$ACCESS_FILE" > /dev/null; then
                BF_RELAY_SETTING="Open Relay detected (* RELAY in access)"
                DETECT_STATUS="FAIL"
                MSG="$BF_RELAY_SETTING"
            else
                BF_RELAY_SETTING="Relay restricted"
                DETECT_STATUS="PASS"
                MSG="$BF_RELAY_SETTING"
            fi
        fi
    else
        SENDMAIL_ACTIVE="no"
        BF_RELAY_SETTING="N/A"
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
        AF_RELAY_SETTING="$BF_RELAY_SETTING"
        return 0
    fi

    log "----------------------- Remediation -----------------------"
    backup "$ACCESS_FILE"
    
    if [ ! -f "$SENDMAIL_CF" ]; then
        log_error "$SENDMAIL_CF not found. Please install sendmail properly."
    fi

    if [ -f "$ACCESS_FILE" ]; then
        sed -i -E '/^[^#]*\*[[:space:]]+RELAY/s/^/#/' "$ACCESS_FILE"
        log_patched "Commented out wildcard RELAY lines in $ACCESS_FILE"
    else
        echo "Connect:localhost RELAY" > "$ACCESS_FILE"
        echo "Connect:127.0.0.1 RELAY" >> "$ACCESS_FILE"
        log_patched "Created $ACCESS_FILE with default restriction"
    fi

    if command -v makemap >/dev/null; then
        makemap hash "$ACCESS_FILE" < "$ACCESS_FILE"
        log_info "Updated access database (makemap)"
    fi
    systemctl restart sendmail 2>/dev/null

    log_info "All remediation actions completed successfully."
    log ""
    log "======================== Remediate Result ========================"

    if [ -f "$ACCESS_FILE" ] && grep -E "^[^#]*\*[[:space:]]+RELAY" "$ACCESS_FILE" > /dev/null; then
        REMEDIATE_STATUS="FAIL"
        AF_RELAY_SETTING="Open relay setting still exists"
        FINAL_MSG="$AF_RELAY_SETTING"
    else
        REMEDIATE_STATUS="PASS"
        AF_RELAY_SETTING="Relay restricted"
        FINAL_MSG="$AF_RELAY_SETTING"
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
    "check_target": "Sendmail spam relay restriction",
    "discussion": "Good: Sendmail is not running, or relay is restricted to localhost/specific IPs.\\nVulnerable: Sendmail allows open relaying (* RELAY in /etc/mail/access).",
    "check_content": "grep -E '^[^#]*\\*[[:space:]]+RELAY' /etc/mail/access\\ngrep 'Relaying denied' /etc/mail/sendmail.cf",
    "fix_text": "Comment out wildcard RELAY lines in /etc/mail/access, then run: makemap hash /etc/mail/access < /etc/mail/access",
    "payload": {
        "severity": "high",
        "port": [25],
        "service": ["sendmail"],
        "protocol": ["TCP"],
        "threat": ["Spam propagation via open relay", "IP blacklisting"],
        "TTP": ["T1583.003", "T1071"],
        "files_checked": ["$ACCESS_FILE", "$SENDMAIL_CF"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "sendmail_active": "$SENDMAIL_ACTIVE",
            "relay_setting": "$BF_RELAY_SETTING"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "sendmail_active": "$SENDMAIL_ACTIVE",
            "relay_setting": "$AF_RELAY_SETTING"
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