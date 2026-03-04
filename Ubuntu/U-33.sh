#!/bin/bash
# U-33: DNS BIND 보안 버전 점검

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-33.log"
JSON_FILE="$DIR/results/U-33.json"
BACKUP_DIR="$DIR/backup/U-33"

BIND_ACTIVE="no"
BIND_VERSION="N/A"
BF_BIND_VERSION="N/A"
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
        log "            [U-33] DNS BIND Security Version Check             "
        log "================================================================"
        log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
        log_info "assessment file: named binary"
        log ""
        log "========================= Detect Result ========================="
    fi
    if pgrep -x "named" > /dev/null; then
        BIND_ACTIVE="yes"
        BIND_V_OUT=$(named -v 2>/dev/null)
        if [ $? -eq 0 ] && [ -n "$BIND_V_OUT" ]; then
            BIND_VERSION=$(echo "$BIND_V_OUT" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)
            V_MAJ=$(echo "$BIND_VERSION" | cut -d. -f1); V_MIN=$(echo "$BIND_VERSION" | cut -d. -f2)
            if [[ "$BIND_V_OUT" == *"9.10.3-P2"* ]] || [ "$V_MAJ" -gt 9 ] || { [ "$V_MAJ" -eq 9 ] && [ "$V_MIN" -ge 10 ]; }; then
                DETECT_STATUS="PASS"; log_ok "Detect status: $DETECT_STATUS"
                log_ok "BIND version : $BIND_VERSION"
            else
                DETECT_STATUS="FAIL"; log_detected "Detect status: $DETECT_STATUS"
                log_detected "BIND version : $BIND_VERSION"
            fi
        else
            BIND_VERSION="Error"; DETECT_STATUS="FAIL"; log_detected "Detect status: $DETECT_STATUS"
            log_detected "BIND version : $BIND_VERSION"
        fi
    else
        BIND_ACTIVE="no"; BIND_VERSION="N/A"; DETECT_STATUS="PASS"; log_ok "Detect status: $DETECT_STATUS"
        log_ok "BIND service active: $BIND_ACTIVE"
    fi
    if [ "$BF_SAVED" = "no" ]; then
        BF_BIND_VERSION="$BIND_VERSION"; BF_SAVED="yes"
    fi
    log "================================================================"
}

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"; return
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
        log_info "Remediation skipped."; REMEDIATE_STATUS="SKIPPED"; return
    fi
    log "-------------------- Remediation --------------------"
    backup "/etc/bind/named.conf"
    sudo pkill -f named 2>/dev/null
    [ -f "/usr/local/bin/named" ] && sudo rm -f /usr/local/bin/named
    if [ -x "$(command -v apt)" ]; then
        sudo apt update && sudo apt install --only-upgrade -y bind9
    else
        sudo yum update -y bind
    fi
    log_info "All remediation actions completed successfully."
    [ -x "$(command -v systemctl)" ] && systemctl restart bind9 2>/dev/null
    log ""
    log "======================== Remediate Result ========================"
    RECHECK="true"; detect
    REMEDIATE_STATUS="$DETECT_STATUS"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["CM-6"],
  "check_target": "DNS BIND Security Version Check",
  "discussion": "Good: A secure version of BIND is in use.\\nVulnerable: An outdated, vulnerable version of BIND is in use.",
  "check_content": "# named -v",
  "fix_text": "Update BIND to the latest security patch using the system package manager (apt/yum).",
  "payload": {
    "severity": "high",
    "port": [53],
    "service": ["bind"],
    "protocol": ["UDP", "TCP"],
    "threat": ["DNS Cache Poisoning"],
    "TTP": ["T1584"],
    "files_checked": ["named"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "bind_active": "$BIND_ACTIVE",
      "bind_version": "$BF_BIND_VERSION"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "bind_active": "$BIND_ACTIVE",
      "bind_version": "$BIND_VERSION"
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