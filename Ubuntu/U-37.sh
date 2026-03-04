#!/bin/bash
# U-37: 웹서비스 상위 디렉토리 접근 제한

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-37.log"
JSON_FILE="$DIR/results/U-37.json"
BACKUP_DIR="$DIR/backup/U-37"

CONF="/etc/apache2/apache2.conf"

APACHE_ACTIVE="no"
ALLOW_OVERRIDE_SETTING="none"
FINAL_REASON=""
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
    if [ "$(id -u)" -ne 0 ]; then
        log_error "Root privileges are required."
        exit 1
    fi
}

detect() {
    log "================================================================"
    log "     [U-37] Web Service Upper Directory Access Restriction      "
    log "================================================================"
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    log_info "assessment file: $CONF"
    log ""
    log "========================= Detect Result ========================="

    if pgrep -x "apache2" > /dev/null; then
        APACHE_ACTIVE="yes"
        if [ -f "$CONF" ]; then
            if grep -r "AllowOverride" "$CONF" | grep -v "#" | grep -qE "\b(All|AuthConfig|Indexes|Options|FileInfo|Limit)\b"; then
                ALLOW_OVERRIDE_SETTING="AllowOverride is not set to None (Vulnerable)"
                DETECT_STATUS="FAIL"
            else
                ALLOW_OVERRIDE_SETTING="AllowOverride is set to None"
                DETECT_STATUS="PASS"
            fi
        else
            log_error "Config missing"
            DETECT_STATUS="FAIL"
        fi
    else
        APACHE_ACTIVE="no"
        ALLOW_OVERRIDE_SETTING="Apache service not active"
        DETECT_STATUS="PASS"
    fi

    if [ "$DETECT_STATUS" = "PASS" ]; then
        log_ok "Detect status: PASS"
        log_ok "$ALLOW_OVERRIDE_SETTING"
    else
        log_detected "Detect status: FAIL"
        log_detected "$ALLOW_OVERRIDE_SETTING"
    fi
    log "================================================================="
}

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        return 0
    fi
    log ""

    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then
        DO_REMEDIATE="yes"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then
        DO_REMEDIATE="no"
    else
        read -rp "Proceed with remediation? (Y/n): " answer
        case "$answer" in
            [Yy]|"") DO_REMEDIATE="yes" ;;
            [Nn])    DO_REMEDIATE="no"  ;;
            *)       DO_REMEDIATE="yes" ;;
        esac
    fi

    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Skipped."
        REMEDIATE_STATUS="FAIL"
        return 0
    fi

    backup "$CONF"

    sed -i -E 's/AllowOverride[[:space:]]+(All|AuthConfig|Indexes|Options|FileInfo|Limit)/AllowOverride None/gi' "$CONF"
    log_patched "Set AllowOverride to None"
    log_info "All remediation actions completed successfully."
    log ""
    log "======================== Remediate Result ========================"

    systemctl restart apache2 2>/dev/null

    if grep -r "AllowOverride" "$CONF" | grep -v "#" | grep -qE "\b(All|AuthConfig|Indexes|Options|FileInfo|Limit)\b"; then
        REMEDIATE_STATUS="FAIL"
        FINAL_REASON="AllowOverride still not set to None"
    else
        REMEDIATE_STATUS="PASS"
        FINAL_REASON="AllowOverride set to None"
    fi

    if [ "$REMEDIATE_STATUS" = "PASS" ]; then
        log_ok "Remediate status: PASS"
        log_ok "$FINAL_REASON"
    else
        log_detected "Remediate status: FAIL"
        log_detected "$FINAL_REASON"
    fi
    log "=================================================================="
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["SC-7", "AC-18"],
  "check_target": "Web Service Upper Directory Access Restriction",
  "payload": {
    "severity": "high",
    "service": ["apache2"],
    "files_checked": ["$CONF"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "BF_apache_active": "$APACHE_ACTIVE",
      "BF_allow_override": "$ALLOW_OVERRIDE_SETTING"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "AF_apache_active": "$APACHE_ACTIVE",
      "AF_allow_override": "${FINAL_REASON:-$ALLOW_OVERRIDE_SETTING}"
    }
  ]
}
EOF
    log ""
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ -n "$BACKUP_FILE" ]; then log_info "$BACKUP_FILE"; else log_info "$BACKUP_DIR no backup"; fi
}

main() {
  init_path
  detect
  remediate
  write_json
}

main