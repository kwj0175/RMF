#!/bin/bash
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-55.log"
JSON_FILE="$DIR/results/U-55.json"
BACKUP_DIR="$DIR/backup/U-55"
BACKUP_FILE=""
BACKUP_MADE="no"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"

HOST_FILE="/etc/hosts.lpd"
FILE_EXIST="no"
OWNER_BEFORE="N/A"
PERM_BEFORE="N/A"

init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")"
}

log_file() {
  local msg="$*"
  msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
  printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }
# [INFO] -> white
log_info() { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
# [OK] -> green, BOLD
log_ok() { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
# [DETECTED] -> orange (yellow), BOLD
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
# [ERROR] -> red, BOLD
log_error() { echo -e "\033[31m\033[1m[ERROR] $*\033[0m"; log_file "[ERROR] $*"; }
# [BACKUP] -> white
log_backup() { echo -e "\033[37m[BACKUP] $*\033[0m"; log_file "[BACKUP] $*"; }
# [PATCHED] -> green, BOLD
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
      BACKUP_MADE="yes"
  else
      log_backup "$src no backup"
  fi
}

detect() {
    log "============================================================="
    log "\t[U-55] Set the owner and permissions of the hosts.lpd file"
    log "============================================================="
    log_info $TS
    log_info "assessment file: $HOST_FILE"
    
    if [[ -e "$HOST_FILE" ]]; then
        FILE_EXIST="yes"
    fi

    if [ "$FILE_EXIST" = "yes" ]; then
        OWNER_BEFORE=$(stat -c "%U" "$HOST_FILE")
        PERM_BEFORE=$(stat -c "%a" "$HOST_FILE")
        if [ "$PERM_BEFORE" -eq 600 ] && [ "$OWNER_BEFORE" = "root" ]; then
            DETECT_STATUS="PASS"
        else
            DETECT_STATUS="FAIL"
        fi
    fi

    OWNER_AFTER="$OWNER_BEFORE"
    PERM_AFTER="$PERM_BEFORE"

    log "\n======================= Detect Result ======================="
    if [[ "$DETECT_STATUS" == "FAIL" ]]; then
        log_detected "Detect Status: $DETECT_STATUS"
        log_detected "hosts.lpd file exist: $FILE_EXIST"
        log_detected "hosts.lpd owner: $OWNER_BEFORE"
        log_detected "hosts.lpd permission: $PERM_BEFORE"
    else
        log_ok "Detect Status: $DETECT_STATUS"
        log_ok "hosts.lpd file exist: $FILE_EXIST"
        log_ok "hosts.lpd owner: $OWNER_BEFORE"
        log_ok "hosts.lpd permission: $PERM_BEFORE"
    fi
    log "=============================================================\n"
}

remediate() {
    if [ "$DETECT_STATUS" == "PASS" ]; then
        log_info "Not vulnerable. Remediation skipped."
        REMEDIATE_STATUS="PASS"
        return
    fi

    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then
        DO_REMEDIATE="yes"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then
        DO_REMEDIATE="no"
    else
        read -rp "Do you want remediate? (Y/n): " answer
        case "$answer" in
            [Yy]|"") DO_REMEDIATE="yes" ;;
            [Nn])    DO_REMEDIATE="no"  ;;
            *)       DO_REMEDIATE="no"  ;;
        esac
    fi

    log_file "[INFO] Do you want remediate? (Y/n): $DO_REMEDIATE"

    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"
        log "\n===================== Remediate Result ======================"
        log_info "Remediate Status: $REMEDIATE_STATUS"
        log_info "hosts.lpd owner: $OWNER_BEFORE"
        log_info "hosts.lpd permission: $PERM_BEFORE"
        log "=============================================================\n"
        return
    fi

    backup "$HOST_FILE"

    if [[ "$OWNER_BEFORE" != "root" ]]; then
        chown root:root "$HOST_FILE"
        log_patched "$HOST_FILE owner set root"
    fi

    if [[ "$PERM_BEFORE" != 600 ]]; then
        chmod 600 "$HOST_FILE"
        log_patched "$HOST_FILE permission set 600"
    fi

    OWNER_AFTER=$(stat -c "%U" "$HOST_FILE")
    PERM_AFTER=$(stat -c "%a" "$HOST_FILE")

    if [[ "$OWNER_AFTER" == "root" && "$PERM_AFTER" == "600" ]]; then
        REMEDIATE_STATUS="PASS"
    fi

    log "\n===================== Remediate Result ======================"
    if [ "$REMEDIATE_STATUS" = "PASS" ]; then
        log_ok "Remediate Status: $REMEDIATE_STATUS"
        log_ok "hosts.lpd file exist: $FILE_EXIST"
        log_ok "hosts.lpd owner: $OWNER_AFTER"
        log_ok "hosts.lpd permission: $PERM_AFTER"
    else
        log_detected "Remediate Status: $REMEDIATE_STATUS"
        log_detected "hosts.lpd file exist: $FILE_EXIST"
        log_detected "hosts.lpd owner: $OWNER_AFTER"
        log_detected "hosts.lpd permission: $PERM_AFTER"
    fi
    log "=============================================================\n"
}

write_json() {
  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-3"],
  "check_target": "Set the owner and permissions of the hosts.lpd file",
  "discussion": "Compliant (Good): The hosts.lpd file is deleted, or—if it must be used—the file is owned by root and has permissions set to 600. Vulnerable: The hosts.lpd file is not deleted, or the file is not owned by root, or its permissions are not set to 600.",
  "check_content": "ls –l /etc/hosts.lpd rw------- root <hosts.lpd>",
  "fix_text": "Step 1) Delete the hosts.lpd file # rm -rf /etc/hosts.lpd Step 2) Change the file permissions (if the hosts.lpd file is required) # chmod 600 /etc/hosts.lpd Step 3) Change the owner to root (if the hosts.lpd file is required) # chown root /etc/hosts.lpd",
  "payload": {
        "severity": "low",
        "port": [515],
        "service": ["LPD"],
        "protocol": ["TCP", "LPD"],
        "threat": [],
        "TTP": [],
        "files_checked": ["$HOST_FILE"]
  },
  "results": [
    {
        "phase": "detect",
        "status": "$DETECT_STATUS",
        "file_exist": "$FILE_EXIST",
        "owner": "$OWNER_BEFORE",
        "permission": "$PERM_BEFORE"
    },
    {
        "phase": "remediate",
        "status": "$REMEDIATE_STATUS",
        "file_exist": "$FILE_EXIST",
        "owner": "$OWNER_AFTER",
        "permission": "$PERM_AFTER"
    }
  ]
}
EOF
}

main() {
    init_path
    detect
    remediate
    write_json
    log_info "Log:    $LOG_FILE"
    log_info "Result: $JSON_FILE"
    [ "$BACKUP_MADE" = "yes" ] && log_info "Backup: $BACKUP_FILE" || true
}

main
