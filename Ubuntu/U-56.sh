#!/bin/bash
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-56.log"
JSON_FILE="$DIR/results/U-56.json"
BACKUP_DIR="$DIR/backup/U-56"
BACKUP_FILE=""
BACKUP_MADE="no"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"

# 점검 대상 파일
TARGET_FILE="/etc/profile"

UMASK_SETTING=""
BF_UMASK_SETTING=""
BF_DETECT_STATUS=""
BF_UMASK_VALUE="not_set"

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

get_umask() {
  awk '
    $1=="umask" {
      val=$2
      sub(/[^0-7].*$/, "", val)
      if (val ~ /^[0-7]+$/) v=val
    }
    END { if (v!="") print v }
  ' "$TARGET_FILE" 2>/dev/null || true
}

check_umask_value() {
  if [[ -f "$TARGET_FILE" ]]; then
    local v
    v="$(get_umask)"
    if [[ -z "$v" ]]; then
      log_info "$TARGET_FILE : umask not set"
      UMASK_SETTING="not set"
      DETECT_STATUS="FAIL"
      return
    fi

    if (( 8#$v < 8#22 )); then
      log_info "$TARGET_FILE : umask($v) < 022"
      UMASK_SETTING="under 022"
      DETECT_STATUS="FAIL"
    else
      log_info "$TARGET_FILE : umask($v) >= 022"
      UMASK_SETTING="set"
      DETECT_STATUS="PASS"
    fi
  fi
}

detect() {
  log "============================================================="
  log "\t\t[U-56] UMASK setting management"
  log "============================================================="
  log_info $TS
  log_info "assessment file: $TARGET_FILE"

  check_umask_value
  BF_UMASK_VALUE=$(get_umask); [ -z "$BF_UMASK_VALUE" ] && BF_UMASK_VALUE="not_set"

  BF_UMASK_SETTING=$UMASK_SETTING
  BF_DETECT_STATUS=$DETECT_STATUS

  log "\n======================= Detect Result ======================="
  if [[ "$DETECT_STATUS" == "FAIL" ]]; then
    log_detected "Detect status: $DETECT_STATUS"
    log_detected "UMASK setting: $UMASK_SETTING"
  else
    log_ok "Detect status: $DETECT_STATUS"
    log_ok "UMASK setting: $UMASK_SETTING"
  fi
  log "=============================================================\n"
}

remediate() {
  if [ "$DETECT_STATUS" != "FAIL" ]; then
    log_info "Not vulnerable. Remediation skipped."
    REMEDIATE_STATUS="PASS"
    return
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

  if [ "$DO_REMEDIATE" == "no" ]; then
      log_info "Remediation skipped by user request."
      REMEDIATE_STATUS="SKIPPED"
      log "\n===================== Remediate Result ======================"
      log_info "Remediate Status: $REMEDIATE_STATUS"
      log_info "UMASK setting: $UMASK_SETTING"
      log "=============================================================\n"
      return
  fi

  backup "$TARGET_FILE"

  if grep -Eq '^[[:space:]]*umask[[:space:]]+[0-7]{1,4}([[:space:]]|$)' "$TARGET_FILE"; then
    sed -i -E 's/^([[:space:]]*)umask[[:space:]]+[0-7]{1,4}([[:space:]]|$)/\1umask 022\2/' "$TARGET_FILE"

    if ! grep -Eq '^[[:space:]]*export[[:space:]]+umask([[:space:]]|$)' "$TARGET_FILE"; then
      echo "export umask" | tee -a "$TARGET_FILE" >/dev/null
    fi

    log_patched "$TARGET_FILE -> umask:022"
  else
    echo "umask 022" | tee -a "$TARGET_FILE" >/dev/null
    echo "export umask" | tee -a "$TARGET_FILE" >/dev/null
    log_patched "$TARGET_FILE -> umask:022"
  fi


  check_umask_value

  if [ "$UMASK_SETTING" = "set" ]; then
    REMEDIATE_STATUS="PASS"
  fi

  log "\n===================== Remediate Result ======================"
  if [[ "$REMEDIATE_STATUS" == "FAIL" ]]; then
    log_detected "Remediate status: $REMEDIATE_STATUS"
    log_error "UMASK setting: $UMASK_SETTING"
  else
    log_ok "Remediate status: $REMEDIATE_STATUS"
    log_ok "UMASK setting: $UMASK_SETTING"
  fi
  log "=============================================================\n"
}

write_json() {
  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-3"],
  "check_target": "UMASK setting management",
  "discussion": "Compliant (Good): The UMASK value is set to 022 or higher. Vulnerable: The UMASK value is not set to 022 or higher.",
  "check_content": "#vi /etc/profile UMASK=022",
  "fix_text": "Step 1) Open the /etc/profile file using the vi editor. Step 2) Modify the file as shown below, or add the following lines if they do not exist: umask 022 export umask",
  "payload": {
    "severity": "medium",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": [],
    "TTP": [],
    "files_checked": ["$TARGET_FILE"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "umask_value": "$BF_UMASK_VALUE",
      "umask_status": "$BF_UMASK_SETTING"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "umask_status": "$UMASK_SETTING"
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
