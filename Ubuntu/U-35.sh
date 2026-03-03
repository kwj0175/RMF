#!/bin/bash
# U-35: 웹서비스 디렉토리 리스팅 제거

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-35.log"
JSON_FILE="$DIR/results/U-35.json"
BACKUP_DIR="$DIR/backup/U-35"

CONF_DIR="/etc/apache2"

APACHE_ACTIVE="no"
INDEXES_ENABLED="no"
BF_INDEXES="no"
BF_SAVED="no"
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
RECHECK="false"
BACKUP_FILE=""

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
    if [ "$(id -u)" -ne 0 ]; then
        log_error "Root privileges are required."
        exit 1
    fi
}

detect() {
    if [ "$RECHECK" == "false" ]; then
        log "================================================================"
        log "            [U-35] Web Service Directory Listing Removal        "
        log "================================================================"
        log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
        log_info "assessment target: $CONF_DIR (Recursive)"
        log ""
        log "========================= Detect Result ========================="
    fi

    if pgrep -x "apache2" > /dev/null || pgrep -x "httpd" > /dev/null; then
        APACHE_ACTIVE="yes"
        if grep -r "Options" "$CONF_DIR" | grep -v "#" | grep -q "Indexes"; then
            INDEXES_ENABLED="yes"
            DETECT_STATUS="FAIL"
            VULN_FILES=$(grep -rl "Options" "$CONF_DIR" | xargs grep -l "Indexes")
            log_detected "Detect status: $DETECT_STATUS"
            log_detected "Directory listing enabled in:"
            for f in $VULN_FILES; do
                log_detected " - $f"
            done
        else
            INDEXES_ENABLED="no"
            DETECT_STATUS="PASS"
            log_ok "Detect status: $DETECT_STATUS"
            log_ok "Directory listing is disabled across all configs."
        fi
    else
        APACHE_ACTIVE="no"
        INDEXES_ENABLED="N/A"
        DETECT_STATUS="PASS"
        log_ok "Detect status: $DETECT_STATUS"
        log_ok "Apache service active: $APACHE_ACTIVE"
    fi

    if [ "$BF_SAVED" = "no" ]; then
        BF_INDEXES="$INDEXES_ENABLED"
        BF_SAVED="yes"
    fi
    log "================================================================"
}

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        return
    fi
    log ""
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then
        DO_REMEDIATE="yes"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then
        DO_REMEDIATE="no"
    else
        read -rp "Proceed with remediation? (Y/n): " answer
        case "$answer" in [Yy]|"") DO_REMEDIATE="yes" ;; [Nn]) DO_REMEDIATE="no" ;; *) DO_REMEDIATE="yes" ;; esac
    fi
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    
    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Remediation skipped."
        return
    fi

    log "-------------------- Remediation --------------------"
    
    TARGET_FILES=$(grep -rIl "Options.*Indexes" "$CONF_DIR")
    
    for target in $TARGET_FILES; do
        if [ -f "$target" ]; then
            backup "$target"
            sed -i '/Options/ s/Indexes//g' "$target"
            log_patched "Removed 'Indexes' from $target"
        fi
    done

    log_info "All remediation actions completed successfully."
    [ -x "$(command -v systemctl)" ] && systemctl restart apache2 2>/dev/null
    
    log ""
    log "======================== Remediate Result ========================"
    RECHECK="true"
    detect
    REMEDIATE_STATUS="$DETECT_STATUS"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-18", "SC-7"],
  "check_target": "Web Service Directory Listing Removal",
  "discussion": "Good: Directory listing is disabled globally and in VirtualHosts.\\nVulnerable: 'Indexes' option found in configuration files.",
  "check_content": "# grep -r \"Options\" $CONF_DIR | grep \"Indexes\"",
  "fix_text": "Remove 'Indexes' option from all Apache configuration files in $CONF_DIR.",
  "payload": {
    "severity": "high",
    "port": [80, 443],
    "service": ["http"],
    "protocol": ["TCP"],
    "threat": ["Information Leakage"],
    "TTP": ["T1083"],
    "files_checked": ["$CONF_DIR (Recursive)"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "apache_active": "$APACHE_ACTIVE",
      "directory_listing": "$BF_INDEXES"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "apache_active": "$APACHE_ACTIVE",
      "directory_listing": "$INDEXES_ENABLED"
    }
  ]
}
EOF
    log ""
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    [ -n "$BACKUP_FILE" ] && log_info "Last backup: $BACKUP_FILE" || log_info "$BACKUP_DIR no backup"
}

main() {
  init_path
  detect
  remediate
  write_json
}

main