#!/bin/bash
# U-40: 웹서비스 파일 업로드 및 다운로드 용량 제한

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-40.log"
JSON_FILE="$DIR/results/U-40.json"
BACKUP_DIR="$DIR/backup/U-40"

CONF="/etc/apache2/apache2.conf"
LIMIT_VALUE="5242880"

APACHE_ACTIVE="no"
LIMIT_SETTING="none"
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
    log "      [U-40] Web Service File Upload/Download Capacity Limit    "
    log "================================================================"
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    log_info "assessment file: $CONF"
    log ""
    log "========================= Detect Result ========================="

    if pgrep -x "apache2" > /dev/null; then
        APACHE_ACTIVE="yes"
        if [ -f "$CONF" ]; then
            CURRENT_LIMIT=$(grep -i "LimitRequestBody" "$CONF" | grep -v "#" | awk '{print $2}' | head -1)
            
            if [ -n "$CURRENT_LIMIT" ] && [ "$CURRENT_LIMIT" -gt 0 ]; then
                LIMIT_SETTING="LimitRequestBody is set to $CURRENT_LIMIT"
                DETECT_STATUS="PASS"
                MSG="$LIMIT_SETTING"
            else
                LIMIT_SETTING="LimitRequestBody is 0 or not set (Vulnerable)"
                DETECT_STATUS="FAIL"
                MSG="$LIMIT_SETTING"
            fi
        else
            log_error "Config missing"
            DETECT_STATUS="FAIL"
            MSG="Configuration file not found"
        fi
    else
        APACHE_ACTIVE="no"
        LIMIT_SETTING="N/A"
        DETECT_STATUS="PASS"
        MSG="Apache service is not active"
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
        REMEDIATE_STATUS="FAIL"
        return 0
    fi

    backup "$CONF"
    
    sed -i '/LimitRequestBody/Id' "$CONF"
    
    echo "LimitRequestBody $LIMIT_VALUE" >> "$CONF"
    
    log_patched "Set LimitRequestBody to $LIMIT_VALUE"
    systemctl restart apache2 2>/dev/null

    log_info "All remediation actions completed successfully."
    log ""
    log "======================== Remediate Result ========================"

    if grep -i "LimitRequestBody" "$CONF" | grep -v "#" | grep -q "$LIMIT_VALUE"; then
        REMEDIATE_STATUS="PASS"
        FINAL_MSG="LimitRequestBody updated to $LIMIT_VALUE"
    else
        REMEDIATE_STATUS="FAIL"
        FINAL_MSG="Failed to update LimitRequestBody"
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

    if [ "$APACHE_ACTIVE" == "no" ]; then
        detect_val="N/A"
    elif [ "$DETECT_STATUS" == "FAIL" ]; then
        detect_val="Unlimited"
    else
        detect_val="Set"
    fi

    if [ "$APACHE_ACTIVE" == "no" ]; then
        remediate_val="N/A"
    elif [ "$REMEDIATE_STATUS" == "PASS" ]; then
        remediate_val="Set"
    elif [ "$DETECT_STATUS" == "PASS" ]; then
        remediate_val="Set"
    else
        remediate_val="Unlimited"
    fi

    cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-3", "SC-7"],
  "check_target": "File Upload/Download Capacity Limit",
  "discussion": "Good: LimitRequestBody is configured (e.g., 5MB).\\nVulnerable: LimitRequestBody is missing or set to 0 (Unlimited).",
  "check_content": "# grep -i \"LimitRequestBody\" $CONF",
  "fix_text": "Step 1) Open $CONF\\nStep 2) Set 'LimitRequestBody 5242880' (5MB).\\nStep 3) Restart Apache.",
  "payload": {
    "severity": "medium",
    "port": [80, 443],
    "service": ["apache2"],
    "protocol": ["TCP"],
    "threat": ["Denial of Service"],
    "TTP": ["T1499"],
    "files_checked": ["$CONF"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "apache_active": "$APACHE_ACTIVE",
      "limit_setting": "$detect_val"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "apache_active": "$APACHE_ACTIVE",
      "limit_setting": "$remediate_val"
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