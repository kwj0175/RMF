#!/bin/bash
# U-04: Password file protection

# --- 변수 설정 ---
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"

LOG_FILE="$DIR/logs/U-04.log"
JSON_FILE="$DIR/results/U-04.json"
BACKUP_DIR="$DIR/backup/U-04"

FILE_PASSWD="/etc/passwd"
FILE_SHADOW="/etc/shadow"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

# BF 저장
BF_SAVED="no"
BF_DETECT_STATUS=""
BF_SHADOW_IN_USE="unknown"
BF_PASSWD_NON_X_USERS=()

# AF
AF_SHADOW_IN_USE="unknown"
AF_PASSWD_NON_X_USERS=()

# 백업 목록 추적
BACKUP_FILES=()

init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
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
  local ts base name
  mkdir -p "$BACKUP_DIR"

  ts="$(date '+%Y%m%d_%H%M%S')"
  base="$(basename "$src")"
  name="${base}.${ts}.bak"
  BACKUP_FILE="$BACKUP_DIR/$name"

  if [ -f "$src" ]; then
    cp -p -- "$src" "$BACKUP_FILE"
    BACKUP_FILES+=("$BACKUP_FILE")
    log_backup "$src -> $name"
  else
    log_backup "$src no backup"
  fi
}


detect_core() {
  local -n OUT_NONX=$1
  local -n OUT_SHADOW_USE=$2
  local -n OUT_STATUS=$3

  OUT_NONX=()
  OUT_SHADOW_USE="unknown"
  OUT_STATUS="FAIL"

  if [ ! -r "$FILE_PASSWD" ]; then
    OUT_SHADOW_USE="unknown"
    OUT_STATUS="FAIL"
    return 0
  fi

  while IFS= read -r u; do
    [ -n "$u" ] && OUT_NONX+=("$u")
  done < <(awk -F: '$2!="x"{print $1}' "$FILE_PASSWD" 2>/dev/null || true)

  if [ "${#OUT_NONX[@]}" -gt 0 ]; then
    OUT_SHADOW_USE="no"
    OUT_STATUS="FAIL"
    return 0
  fi

  OUT_SHADOW_USE="yes"
  # shadow 사용이면 /etc/shadow 존재 필수
  if [ ! -e "$FILE_SHADOW" ]; then
    OUT_STATUS="FAIL"
    return 0
  fi

  OUT_STATUS="PASS"
  return 0
}

# 1. 점검
detect() {
  SHADOW_IN_USE="unknown"
  PASSWD_NON_X_USERS=()

  log "============================================================"
  log "      [U-04] Password file protection"
  log "============================================================"
  log_info "assessment time: $(date '+%Y-%m-%d %H:%M:%S')"
  log_info "assessment files: $FILE_PASSWD, $FILE_SHADOW"
  log "============================================================"

  PASSWD_NON_X_USERS=()
  SHADOW_IN_USE="unknown"
  DETECT_STATUS="FAIL"

  detect_core PASSWD_NON_X_USERS SHADOW_IN_USE DETECT_STATUS

  log "==================== Detect Result ============================="
  if [ "$DETECT_STATUS" = "PASS" ]; then
    log_ok "Detect Status: PASS"
    log_ok "Shadow usage: YES (/etc/passwd uses 'x')"
  else
    log_detected "Detect Status: FAIL"
    if [ "$SHADOW_IN_USE" = "no" ]; then
      log_detected "Shadow usage: NO (non-x password field found in /etc/passwd)"
      if [ "${#PASSWD_NON_X_USERS[@]}" -gt 0 ]; then
        log_detected "Non-x users (top): ${PASSWD_NON_X_USERS[*]}"
      fi
    elif [ "$SHADOW_IN_USE" = "yes" ]; then
      log_detected "Shadow usage: YES but /etc/shadow is missing"
    else
      log_detected "Shadow usage: UNKNOWN"
    fi
  fi
  log "============================================================"

  if [ "$BF_SAVED" = "no" ]; then
    BF_DETECT_STATUS="$DETECT_STATUS"
    BF_SHADOW_IN_USE="$SHADOW_IN_USE"
    BF_PASSWD_NON_X_USERS=("${PASSWD_NON_X_USERS[@]}")
    BF_SAVED="yes"
  fi
}


# 2. 수정
remediate() {
  local DO_REMEDIATE="no"
  local total_fail=0

  if [ "$DETECT_STATUS" != "FAIL" ]; then
    log_info "Not vulnerable. Remediation skipped."
    REMEDIATE_STATUS="PASS"
    AF_SHADOW_IN_USE="$SHADOW_IN_USE"
    AF_PASSWD_NON_X_USERS=("${PASSWD_NON_X_USERS[@]}")
    return 0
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
          *)       DO_REMEDIATE="yes" ;;
      esac
  fi
  log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

  if [ "$DO_REMEDIATE" = "no" ]; then
    log_info "Remediation skipped by user request."
    REMEDIATE_STATUS="SKIPPED"
    AF_SHADOW_IN_USE="$SHADOW_IN_USE"
    AF_PASSWD_NON_X_USERS=("${PASSWD_NON_X_USERS[@]}")
    log "====================== Remediate Result ======================="
    log_info "Remediate Status: SKIPPED"
    log "==============================================================="
    return 0
  fi

  log "========================= Remediation ========================="

  # shadow 미사용일 때 pwconv 수행
  if [ "$SHADOW_IN_USE" != "yes" ]; then
    backup "$FILE_PASSWD"
    [ -e "$FILE_SHADOW" ] && backup "$FILE_SHADOW"

    if command -v pwconv >/dev/null 2>&1; then
      if pwconv >/dev/null 2>&1; then
        log_patched "pwconv executed: converted to shadow password scheme"
      else
        log_error "pwconv failed"
        ((total_fail++))
      fi
    else
      log_error "pwconv command not found"
      ((total_fail++))
    fi
  elif [ "$SHADOW_IN_USE" = "yes" ] && [ ! -e "$FILE_SHADOW" ]; then
    log_info "/etc/shadow is missing; attempting pwconv to create it."
    backup "$FILE_PASSWD"
    [ -e "$FILE_SHADOW" ] && backup "$FILE_SHADOW"
    if command -v pwconv >/dev/null 2>&1; then
      pwconv >/dev/null 2>&1 || ((total_fail++))
      log_patched "pwconv executed"
    else
      log_error "pwconv command not found"
      ((total_fail++))
    fi
  fi

  PASSWD_NON_X_USERS=()
  SHADOW_IN_USE="unknown"
  DETECT_STATUS="FAIL"
  detect_core PASSWD_NON_X_USERS SHADOW_IN_USE DETECT_STATUS
  AF_SHADOW_IN_USE="$SHADOW_IN_USE"
  AF_PASSWD_NON_X_USERS=("${PASSWD_NON_X_USERS[@]}")

  log "====================== Remediate Result ======================="
  if [ "$DETECT_STATUS" = "PASS" ] && [ $total_fail -eq 0 ]; then
    REMEDIATE_STATUS="PASS"
    log_ok "Remediate Status: PASS"
    log_ok "All required settings are applied."
  else
    REMEDIATE_STATUS="FAIL"
    log_detected "Remediate Status: FAIL"
    log_detected "System still vulnerable or errors occurred."
  fi
  log "==============================================================="
}


# 3. JSON 저장
write_json() {
  local bf_nonx_count="${#BF_PASSWD_NON_X_USERS[@]}"
  local af_nonx_count="${#AF_PASSWD_NON_X_USERS[@]}"

  local bf_nonx_top="" af_nonx_top=""
  if [ "$bf_nonx_count" -gt 0 ]; then
    bf_nonx_top="$(printf '%s\n' "${BF_PASSWD_NON_X_USERS[@]}" | head -n 5 | sed ':a;N;$!ba;s/\n/ | /g')"
  fi
  if [ "$af_nonx_count" -gt 0 ]; then
    af_nonx_top="$(printf '%s\n' "${AF_PASSWD_NON_X_USERS[@]}" | head -n 5 | sed ':a;N;$!ba;s/\n/ | /g')"
  fi

  cat >"$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["IA-5"],
  "check_target": "Shadow password scheme (pwconv)",
  "discussion": "Good: /etc/passwd uses shadow scheme (2nd field is x for all accounts) and /etc/shadow exists.\\nVulnerable: /etc/passwd contains password hashes (non-x) or /etc/shadow is missing, which may expose password hashes and enable offline cracking.",
  "check_content": "[Linux]\\n# cat /etc/passwd\\n(Ensure 2nd field is 'x' for all accounts)\\n# test -e /etc/shadow\\n(Ensure /etc/shadow exists when using shadow scheme)",
  "fix_text": "[Linux]\\nStep 1) Backup /etc/passwd (and /etc/shadow if exists).\\nStep 2) If /etc/passwd contains non-x password fields, run: pwconv",
  "payload": {
    "severity": "high",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": ["Password hash exposure", "Offline password cracking"],
    "TTP": ["T1003.008"],
    "files_checked": ["$FILE_PASSWD", "$FILE_SHADOW"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$BF_DETECT_STATUS",
      "shadow_in_use": "$BF_SHADOW_IN_USE",
      "non_x_user_count": "$bf_nonx_count",
      "non_x_users_top": "$bf_nonx_top"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "shadow_in_use": "$AF_SHADOW_IN_USE",
      "non_x_user_count": "$af_nonx_count",
      "non_x_users_top": "$af_nonx_top"
    }
  ]
}
EOF
}

main() {
  init_path

  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    log_error "Root privileges are required. Run with sudo."
    exit 1
  fi

  detect
  local initial="$DETECT_STATUS"

  remediate
  write_json

  if [ "$initial" = "FAIL" ]; then
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    for f in "${BACKUP_FILES[@]}"; do
      log_info "$f"
    done
    log_info "Exit."
  fi
}

main "$@"