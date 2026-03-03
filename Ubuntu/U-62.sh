#!/bin/bash
# =========================================================================
# KISA Security Check Script - U-62
# ftp 기본 계정 shell 제한 (Detect + Remediate)
# =========================================================================

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="${DIR}/logs/U-62.log"
JSON_FILE="${DIR}/results/U-62.json"
BACKUP_DIR="${DIR}/backup/U-62"

AUTO_REMEDIATE="false"
NO_REMEDIATE="false"     # -n 옵션이면 true
DO_REMEDIATE="no"

TARGET_SHELL="/bin/false"
SAFE_SHELLS=("/bin/false" "/sbin/nologin" "/usr/sbin/nologin")

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

DETECT_FTP_EXISTS="no"
DETECT_FTP_SHELL=""

POST_FTP_EXISTS="no"
POST_FTP_SHELL=""

BACKED_UP_FILES=()
ASSESSMENT_FILE="/etc/passwd"

init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
  : >> "$LOG_FILE"
}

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
  local ts base name dst
  mkdir -p "$BACKUP_DIR"

  ts="$(date '+%Y%m%d_%H%M%S')"
  base="$(basename "$src")"
  name="${base}.${ts}.bak"
  dst="$BACKUP_DIR/$name"

  if [ -f "$src" ]; then
    cp -p -- "$src" "$dst"
    BACKED_UP_FILES+=("$dst")
    log_backup "$src -> $name"
  else
    log_backup "$src no backup"
  fi
}

json_escape_multiline() {
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g' | sed ':a;N;$!ba;s/\n/\\n/g'
}

while getopts "rynh" opt; do
  case "$opt" in
    r|y) AUTO_REMEDIATE="true" ;;
    n) NO_REMEDIATE="true" ;;
    h)
      echo "Usage: sudo bash $0 [-r]"
      echo "  -r   Auto-remediation (no prompt)"
      exit 0
      ;;
    \?)
      echo "Invalid option: -$OPTARG"
      exit 1
      ;;
  esac
done

is_safe_shell() {
  local sh="$1" s
  for s in "${SAFE_SHELLS[@]}"; do
    [ "$sh" = "$s" ] && return 0
  done
  return 1
}

take_snapshot() {
  local prefix="$1"
  local line shell

  line="$(getent passwd ftp 2>/dev/null || true)"
  if [ -z "$line" ]; then
    printf -v "${prefix}_FTP_EXISTS" '%s' "no"
    printf -v "${prefix}_FTP_SHELL" '%s' ""
    return 0
  fi

  shell="${line##*:}"
  printf -v "${prefix}_FTP_EXISTS" '%s' "yes"
  printf -v "${prefix}_FTP_SHELL" '%s' "$shell"
}

print_detect_result() {
  log "====================== Detect Result ======================"
  if [ "$DETECT_STATUS" = "PASS" ]; then
    log_ok "Detect Status: PASS"
  else
    log_detected "Detect Status: FAIL"
  fi

  if [ "$DETECT_FTP_EXISTS" = "yes" ]; then
    log_ok "ftp account exists: YES"
    if is_safe_shell "$DETECT_FTP_SHELL"; then
      log_ok "ftp shell restricted: YES ($DETECT_FTP_SHELL)"
    else
      log_detected "ftp shell restricted: NO ($DETECT_FTP_SHELL)"
    fi
  else
    log_ok "ftp account exists: NO"
    log_ok "ftp shell restricted: N/A"
  fi
  log "==========================================================="
}

detect() {
  take_snapshot "DETECT"
  DETECT_FTP_EXISTS="$DETECT_FTP_EXISTS"
  DETECT_FTP_SHELL="$DETECT_FTP_SHELL"

  if [ "$DETECT_FTP_EXISTS" = "no" ]; then
    DETECT_STATUS="PASS"
  else
    if is_safe_shell "$DETECT_FTP_SHELL"; then
      DETECT_STATUS="PASS"
    else
      DETECT_STATUS="FAIL"
    fi
  fi

  print_detect_result
}

prompt_remediation() {
  if [ "$NO_REMEDIATE" = "true" ]; then
    DO_REMEDIATE="no"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    log_info "Remediation skipped (-n flag)."
    return 1
  fi
  local answer
  read -rp "Proceed with remediation? (Y/n): " answer
  case "$answer" in
    [Yy]|"") DO_REMEDIATE="yes" ;;
    [Nn])     DO_REMEDIATE="no" ;;
    *)        DO_REMEDIATE="yes" ;;
  esac
  log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

  if [ "$DO_REMEDIATE" = "no" ]; then
    log_info "Remediation skipped by user request."
    return 1
  fi
  return 0
}

print_remediate_result() {
  log "==================== Remediate Result ======================"
  case "$REMEDIATE_STATUS" in
    PASS)    log_ok "Remediate Status: PASS" ;;
    FAIL)    log_detected "Remediate Status: FAIL" ;;
    SKIPPED) log_info "Remediate Status: SKIPPED" ;;
    *)       log_info "Remediate Status: $REMEDIATE_STATUS" ;;
  esac

  if [ "$POST_FTP_EXISTS" = "yes" ]; then
    log_ok "ftp account exists: YES"
    if is_safe_shell "$POST_FTP_SHELL"; then
      log_ok "ftp shell restricted: YES ($POST_FTP_SHELL)"
    else
      log_detected "ftp shell restricted: NO ($POST_FTP_SHELL)"
    fi
  else
    log_ok "ftp account exists: NO"
    log_ok "ftp shell restricted: N/A"
  fi
  log "==========================================================="
}

remediate() {
  if [ "$DETECT_STATUS" = "PASS" ]; then
    DO_REMEDIATE="no"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

    REMEDIATE_STATUS="PASS"
    take_snapshot "POST"
    POST_FTP_EXISTS="$POST_FTP_EXISTS"
    POST_FTP_SHELL="$POST_FTP_SHELL"
    return 0
  fi

  if [ "$AUTO_REMEDIATE" = "true" ]; then
    DO_REMEDIATE="yes"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    log_info "Auto-remediation enabled (-r)."
  else
    if ! prompt_remediation; then
      REMEDIATE_STATUS="SKIPPED"
      take_snapshot "POST"
      POST_FTP_EXISTS="$POST_FTP_EXISTS"
      POST_FTP_SHELL="$POST_FTP_SHELL"
      return 0
    fi
  fi

  backup "/etc/passwd"

  if usermod -s "$TARGET_SHELL" ftp 2>/dev/null; then
    log_patched "Changed ftp shell via usermod: $DETECT_FTP_SHELL -> $TARGET_SHELL"
  else
    if awk -F: -v OFS=: -v tgt="$TARGET_SHELL" '($1=="ftp"){$7=tgt} {print}' /etc/passwd > /etc/passwd.tmp.u62 \
      && cp -f /etc/passwd.tmp.u62 /etc/passwd \
      && rm -f /etc/passwd.tmp.u62; then
      chown root:root /etc/passwd 2>/dev/null || true
      chmod 644 /etc/passwd 2>/dev/null || true
      log_patched "Changed ftp shell via direct edit: $DETECT_FTP_SHELL -> $TARGET_SHELL"
    else
      log_error "Failed to modify /etc/passwd. Manual fix required."
      REMEDIATE_STATUS="FAIL"
      take_snapshot "POST"
      POST_FTP_EXISTS="$POST_FTP_EXISTS"
      POST_FTP_SHELL="$POST_FTP_SHELL"
      return 1
    fi
  fi

  take_snapshot "POST"
  POST_FTP_EXISTS="$POST_FTP_EXISTS"
  POST_FTP_SHELL="$POST_FTP_SHELL"

  if [ "$POST_FTP_EXISTS" = "no" ]; then
    REMEDIATE_STATUS="PASS"
  else
    if is_safe_shell "$POST_FTP_SHELL"; then
      REMEDIATE_STATUS="PASS"
    else
      REMEDIATE_STATUS="FAIL"
    fi
  fi
}

write_json() {
  local backed="[]"
  local b i
  local before_esc after_esc

  if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
    backed="["
    for i in "${!BACKED_UP_FILES[@]}"; do
      b="$(json_escape_multiline "${BACKED_UP_FILES[$i]}")"
      if [ "$i" -gt 0 ]; then backed="${backed},"; fi
      backed="${backed}\"${b}\""
    done
    backed="${backed}]"
  fi

  before_esc="$(json_escape_multiline "$DETECT_FTP_SHELL")"
  after_esc="$(json_escape_multiline "$POST_FTP_SHELL")"

  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-2"],
  "check_target": "ftp account shell restriction",
  "discussion": "Good: ftp account is absent or has a non-login shell.\\nVulnerable: ftp account has a login-capable shell.",
  "check_content": "Check whether ftp account exists and if its login shell is restricted (e.g., /bin/false, /sbin/nologin, /usr/sbin/nologin).",
  "fix_text": "Set ftp account shell to a non-login shell (e.g., usermod -s /bin/false ftp or usermod -s /usr/sbin/nologin ftp) after backing up /etc/passwd.",
  "payload": {
    "severity": "medium",
    "port": [],
    "service": ["ftp"],
    "protocol": [],
    "threat": ["Unauthorized interactive login via ftp account"],
    "TTP": [],
    "files_checked": ["/etc/passwd"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "ftp_account_exists": "$DETECT_FTP_EXISTS",
      "ftp_shell_before": "$before_esc",
      "backup_files": []
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "ftp_account_exists": "$POST_FTP_EXISTS",
      "ftp_shell_before": "$before_esc",
      "ftp_shell_after": "$after_esc",
      "backup_files": $backed
    }
  ]
}
EOF
}

main() {
  init_path

  if [ "$EUID" -ne 0 ]; then
    log_error "Root privileges are required. (sudo bash $0)"
    exit 1
  fi

  log "============================================================"
  log "           [U-62] FTP Account Shell Restriction"
  log "============================================================"
  log_info "$TS"
  log_info "assessment file: $ASSESSMENT_FILE"

  detect
  remediate

  if [ "$DETECT_STATUS" = "PASS" ]; then
    log_info "FTP account is absent or already uses a non-login shell. No change required."
    write_json
    exit 0
  fi

  print_remediate_result
  write_json

  if [ "$DETECT_STATUS" = "FAIL" ]; then
    log_info "Log file: $LOG_FILE"
    log_info "Result JSON: $JSON_FILE"

    local backup_line="none"
    if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
      backup_line="$(printf '%s, ' "${BACKED_UP_FILES[@]}")"
      backup_line="${backup_line%, }"
    fi
    log_info "Backup files: $backup_line"
  fi 
}

main

