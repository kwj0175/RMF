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
RELAY_SETTING="none"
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
    log "           [U-31] Sendmail Spam Relay Restriction               "
    log "================================================================"
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    log_info "assessment files: $ACCESS_FILE, $SENDMAIL_CF"
    log ""
    log "========================= Detect Result ========================="


    if pgrep -x "sendmail" > /dev/null; then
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
            if grep -q "Relaying denied" "$SENDMAIL_CF"; then
                RELAY_SETTING="Relay denied via sendmail.cf (R\$* rule)"
                DETECT_STATUS="PASS"
                MSG="$RELAY_SETTING"
            elif grep -E "^[^#]*\*[[:space:]]+RELAY" "$ACCESS_FILE" > /dev/null; then
                RELAY_SETTING="Open Relay detected (* RELAY in access)"
                DETECT_STATUS="FAIL"
                MSG="$RELAY_SETTING"
            else
                RELAY_SETTING="Relay restricted"
                DETECT_STATUS="PASS"
                MSG="$RELAY_SETTING"
            fi
        fi
    else
        SENDMAIL_ACTIVE="no"
        RELAY_SETTING="N/A"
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
        FINAL_MSG="Open relay setting still exists"
    else
        REMEDIATE_STATUS="PASS"
        FINAL_MSG="Relay restrictions applied"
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
        detect_val="$RELAY_SETTING"
        if [ "$REMEDIATE_STATUS" == "PASS" ]; then
            remediate_val="Restricted"
        else
            remediate_val="Open Relay"
        fi
    fi

    cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-6"],
  "check_target": "Sendmail Spam Relay Restriction",
  "discussion": "Good: Sendmail relays are restricted to localhost or specific IPs.\\nVulnerable: Sendmail allows open relaying (* RELAY).",
  "check_content": "Check $ACCESS_FILE for wildcards (* RELAY) and verify $SENDMAIL_CF existence.",
  "fix_text": "Step 1) Edit $ACCESS_FILE.\\nStep 2) Comment out lines with wildcards (* RELAY).\\nStep 3) Run 'makemap hash $ACCESS_FILE < $ACCESS_FILE'.",
  "payload": {
    "severity": "high",
    "port": [25],
    "service": ["sendmail"],
    "protocol": ["TCP"],
    "threat": ["Spam Propagation", "Blacklisting"],
    "TTP": ["T1583.003", "T1071"],
    "files_checked": ["$ACCESS_FILE", "$SENDMAIL_CF"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "sendmail_active": "$SENDMAIL_ACTIVE",
      "relay_setting": "$detect_val"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "sendmail_active": "$SENDMAIL_ACTIVE",
      "relay_setting": "$remediate_val"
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