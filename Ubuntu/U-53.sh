#!/bin/bash
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-53.log"
JSON_FILE="$DIR/results/U-53.json"
BACKUP_DIR="$DIR/backup/U-53"
BACKUP_FILE=""
BACKUP_MADE="no"

PASSWD_FILE="/etc/passwd"
ACCOUNTS=("daemon" "bin" "sys" "adm" "listen" "nobody" "nobody4" "noaccess" "diag" "operator" "games" "gopher")
VULNERABLE=()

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

# ============================================================================
# 5. 취약점 탐지
# ============================================================================
detect() {
  log "============================================================="
  log "\t\t[U-53] Audit user shells"
  log "============================================================="
  log_info $TS
  log_info "assessment file: $PASSWD_FILE"

  for account in "${ACCOUNTS[@]}"; do
      # 계정 존재 여부 확인
      if grep -q "^${account}:" "$PASSWD_FILE"; then
          shell=$(grep "^${account}:" "$PASSWD_FILE" | cut -d: -f7)
          uid=$(grep "^${account}:" "$PASSWD_FILE" | cut -d: -f3)

          if [ "$shell" != "/bin/false" ] && \
             [ "$shell" != "/sbin/nologin" ] && \
             [ "$shell" != "/usr/sbin/nologin" ]; then
              log_detected "$account (UID: $uid) → $shell"
              VULNERABLE+=("$account")
          else
              log_info "$account (UID: $uid) → $shell"
          fi
      else
          log_info "$account: Account not found"
      fi
  done

  if [[ ${#VULNERABLE[@]} -gt 0 ]]; then
      DETECT_STATUS="FAIL"
  fi

  log "\n======================= Detect Result ======================="
  if [[ "$DETECT_STATUS" == "FAIL" ]]; then
      log_detected "Detect Status: $DETECT_STATUS"
      log_detected "Vulnerable accounts (${#VULNERABLE[@]}): $(IFS=','; echo "${VULNERABLE[*]}")"
  else
      log_ok "Detect Status: $DETECT_STATUS"
      log_ok "Vulnerable accounts: 0"
  fi
  log "=============================================================\n"
}

remediate() {
  DO_REMEDIATE="no"
  SUCCESS_COUNT=0
  FAIL_COUNT=0
  REMAINING_VULN_COUNT=0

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
      REMAINING_VULN_COUNT=${#VULNERABLE[@]}
      log "\n===================== Remediate Result ======================"
      log_info "Remediate Status: $REMEDIATE_STATUS"
      log_info "Vulnerable accounts (${REMAINING_VULN_COUNT}): $(IFS=','; echo "${VULNERABLE[*]}")"
      log "=============================================================\n"
      return
  fi

  backup "$PASSWD_FILE"

  for account in "${VULNERABLE[@]}"; do
    old_shell=$(grep "^${account}:" $PASSWD_FILE | cut -d: -f7)
    
    # usermod로 shell 변경
    if usermod -s /bin/false "$account" 2>/dev/null; then
        new_shell=$(grep "^${account}:" $PASSWD_FILE | cut -d: -f7)
        log_patched "$account: $old_shell → $new_shell"
        ((SUCCESS_COUNT++))
    else
        log_error "$account: Remediate failed"
        ((FAIL_COUNT++))
        new_shell="$old_shell"
    fi
  done

  if [[ ${#VULNERABLE[@]} -eq $SUCCESS_COUNT ]]; then
    REMEDIATE_STATUS="PASS"
  fi

  REMAINING_VULN_COUNT=0
  REMAINING_VULN_ACCOUNTS=()
  for account in "${VULNERABLE[@]}"; do
    if grep -q "^${account}:" "$PASSWD_FILE"; then
      shell=$(grep "^${account}:" "$PASSWD_FILE" | cut -d: -f7)
      if [ "$shell" != "/bin/false" ] && \
        [ "$shell" != "/sbin/nologin" ] && \
        [ "$shell" != "/usr/sbin/nologin" ]; then
        ((REMAINING_VULN_COUNT++))
        REMAINING_VULN_ACCOUNTS+=("$account")
      fi
    fi
  done
  
  log "\n===================== Remediate Result ======================"
  if [[ "$REMEDIATE_STATUS" == "FAIL" ]]; then
    log_detected "Remediate status: $REMEDIATE_STATUS"
    log_detected "Vulnerable accounts: $REMAINING_VULN_COUNT"
  else
    log_ok "Remediate status: $REMEDIATE_STATUS"
    log_ok "Vulnerable accounts: $REMAINING_VULN_COUNT"
  fi
  log "=============================================================\n"

}

write_json() {
  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-3"],
  "check_target": "Audit user shells",
  "discussion": "Compliant (good): Non-login accounts are assigned a restricted shell (e.g., /bin/false or /sbin/nologin). Vulnerable (Vulnerable): Non-login accounts are not assigned a restricted shell (e.g., /bin/false or /sbin/nologin)",
  "check_content": "#cat /etc/passwd | egrep '^daemon|^bin|^sys|^adm|^listen|^nobody|^nobody4|^noaccess|^diag|^operator|^games|^gopher' | grep –v 'admin'",
  "fix_text": "Assigning /bin/false or /sbin/nologin shells to non-login accounts",
  "payload": {
    "severity": "low",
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
      "total_accounts": ${#ACCOUNTS[@]},
      "vulnerable_count": ${#VULNERABLE[@]},
      "vulnerable_accounts": "$(IFS=','; echo "${VULNERABLE[*]}")"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "total_accounts": ${#ACCOUNTS[@]},
      "vulnerable_count": ${REMAINING_VULN_COUNT:-0},
      "vulnerable_accounts": "$(IFS=','; echo "${REMAINING_VULN_ACCOUNTS[*]}")",
      "success_count": ${SUCCESS_COUNT:-0},
      "fail_count": ${FAIL_COUNT:-0}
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