#!/bin/bash
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-58.log"
JSON_FILE="$DIR/results/U-58.json"
BACKUP_DIR="$DIR/backup/U-58"
BACKUP_FILE=""
BACKUP_MADE="no"

PASSWD_FILE="/etc/passwd"
VULNERABLE_USERS=()
BF_DETECT_USERS=""
BF_REMEDIATE_USERS=()
BF_REMEDIATE_USERS_STR=""

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"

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
  log "[U-58] Manage the existence of the directory designated as the home directory"
  log "============================================================="
  log_info $TS
  log_info "assessment file: $PASSWD_FILE"

  while IFS=: read -r username password uid gid comment homedir shell; do
    # 시스템 계정 제외 (nologin, false 쉘)
    if [[ "$shell" == */nologin ]] || [[ "$shell" == */false ]]; then
        continue
    fi

    # 홈 디렉터리 필드가 비어있거나, 지정은 됐지만 실제 디렉터리가 없는 경우 취약
    if [[ -z "$homedir" || ! -d "$homedir" ]]; then
        VULNERABLE_USERS+=("$username:$uid:$gid:$homedir:$shell")
    fi
  done < $PASSWD_FILE

  if [ "${#VULNERABLE_USERS[@]}" -gt 0 ]; then
    DETECT_STATUS="FAIL"
  fi

  BF_DETECT_USERS=$(IFS=,; printf '%s' "${VULNERABLE_USERS[*]}")

  log "\n======================= Detect Result ======================="
    if [[ "$DETECT_STATUS" == "FAIL" ]]; then
        log_detected "Detect status: $DETECT_STATUS"
        printf '%s\n' "${VULNERABLE_USERS[@]}" | while IFS= read -r f; do
            log_detected "Users without a home directory: $f"
        done
    else
        log_ok "Detect status: $DETECT_STATUS"
        log_ok "Users without a home directory: None"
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
      BF_REMEDIATE_USERS_STR="$BF_DETECT_USERS"
      log "\n===================== Remediate Result ======================"
      log_info "Remediate Status: $REMEDIATE_STATUS"
      printf '%s\n' "${VULNERABLE_USERS[@]}" | while IFS= read -r f; do
          log_info "Users without a home directory: $f"
      done
      log "=============================================================\n"
      return
  fi
  backup "$PASSWD_FILE"

  CREATED_HOMES=()   # 성공적으로 생성된 홈 디렉터리 목록

  for user_info in "${VULNERABLE_USERS[@]}"; do
    IFS=: read -r username uid gid homedir shell <<< "$user_info"

    if [[ -z "$homedir" ]]; then
      # Case 1: passwd 홈 필드가 비어있음 → 경로 설정 후 디렉터리 생성
      NEW_HOME="/home/$username"
      if ! usermod -d "$NEW_HOME" "$username" 2>/dev/null; then
        log_error "Failed to update home field in passwd: $username"
        BF_REMEDIATE_USERS+=("$user_info")
        continue
      fi
      log_patched "HOME field updated: $username -> $NEW_HOME"
    else
      # Case 2: 경로는 지정됐지만 실제 디렉터리가 없음 → 지정된 경로 그대로 생성
      NEW_HOME="$homedir"
    fi

    if mkdir -p "$NEW_HOME" 2>/dev/null; then
        chown "$username:$gid" "$NEW_HOME" 2>/dev/null
        chmod 700 "$NEW_HOME" 2>/dev/null

        if [ -d /etc/skel ]; then
            cp -r /etc/skel/. "$NEW_HOME/" 2>/dev/null
            chown -R "$username:$gid" "$NEW_HOME" 2>/dev/null
        fi

        if [ -d "$NEW_HOME" ]; then
            log_patched "HOME directory created: $username -> $NEW_HOME"
            CREATED_HOMES+=("$username:$NEW_HOME")
        else
            log_error "Directory verification failed: $NEW_HOME"
            BF_REMEDIATE_USERS+=("$user_info")
        fi
    else
        log_error "Directory creation failed: $NEW_HOME"
        BF_REMEDIATE_USERS+=("$user_info")
    fi
  done

  if [ "${#BF_REMEDIATE_USERS[@]}" -eq 0 ]; then
    REMEDIATE_STATUS="PASS"
  fi

  BF_REMEDIATE_USERS_STR=$(IFS=,; printf '%s' "${BF_REMEDIATE_USERS[*]}")

  log "\n===================== Remediate Result ======================"
  if [[ "$REMEDIATE_STATUS" == "FAIL" ]]; then
      log_detected "Remediate Status: $REMEDIATE_STATUS"
  else
      log_ok "Remediate Status: $REMEDIATE_STATUS"
  fi

  if [ "${#CREATED_HOMES[@]}" -gt 0 ]; then
      log_info "Created home directories:"
      for entry in "${CREATED_HOMES[@]}"; do
          log_patched "  ${entry%%:*} -> ${entry#*:}"
      done
  fi

  if [ "${#BF_REMEDIATE_USERS[@]}" -gt 0 ]; then
      log_info "Failed to create home directories:"
      for entry in "${BF_REMEDIATE_USERS[@]}"; do
          log_detected "  ${entry%%:*}"
      done
  fi
  log "=============================================================\n"
}

write_json() {
cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-17", "IA-2"],
    "check_target": "Manage the existence of the directory designated as the home directory",
    "discussion": "Compliant: No accounts were found with an unassigned home directory. Vulnerable: One or more accounts were found with an unassigned home directory.",
    "check_content": "Verify whether a home directory is assigned for each user account # cat /etc/passwd",
    "fix_text": "Step 1) Delete user accounts without a home directory Linux command: # userdel <user_name> Step 2) Assign a home directory to user accounts without one Edit /etc/passwd: # vi /etc/passwd Example (home directory set to /): test:x:501:501::/:/bin/bash Example (corrected home directory: / → /home/test): test:x:501:501::/home/test:/bin/bash",
    "payload": {
        "severity": "medium",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": [],
        "TTP": [],
        "files_checked": ["$PASSWD_FILE"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "users_missing_homedir": "$BF_DETECT_USERS"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "users_missing_homedir": "$BF_REMEDIATE_USERS_STR",
            "created_homedirs": "$(IFS=','; echo "${CREATED_HOMES[*]}")"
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