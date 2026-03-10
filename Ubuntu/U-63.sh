#!/bin/bash
# =========================================================================
# KISA Security Check Script - U-63
# ftpusers 파일 소유자 및 권한 설정 (Detect + Remediate)
# =========================================================================

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="${DIR}/logs/U-63.log"
JSON_FILE="${DIR}/results/U-63.json"
BACKUP_DIR="${DIR}/backup/U-63"

AUTO_REMEDIATE="false"
NO_REMEDIATE="false"     # -n 옵션이면 true
DO_REMEDIATE="no"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

TARGET_OWNER="root"
TARGET_PERM_OCT="640"
TARGET_PERM_DEC=$((8#640))

CANDIDATE_FILES=(
  "/etc/ftpusers"
  "/etc/ftpd/ftpusers"
  "/etc/vsftpd/ftpusers"
  "/etc/vsftpd/user_list"
  "/etc/vsftpd.ftpusers"
  "/etc/vsftpd.user_list"
)

ASSESSMENT_FILE="/etc/ftpusers, /etc/ftpd/ftpusers, /etc/vsftpd/ftpusers, /etc/vsftpd/user_list, /etc/vsftpd.ftpusers, /etc/vsftpd.user_list"

DETECT_FILES=()
POST_FILES=()
BACKED_UP_FILES=()

FTPUSERS_PRESENT="no"
POST_FTPUSERS_PRESENT="no"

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

check_one_file() {
  local f="$1"
  local owner perm perm_dec owner_ok perm_ok

  owner="$(stat -c "%U" "$f" 2>/dev/null || echo "")"
  perm="$(stat -c "%a" "$f" 2>/dev/null || echo "")"

  owner_ok="no"
  [ "$owner" = "$TARGET_OWNER" ] && owner_ok="yes"

  perm_ok="no"
  if [ -n "$perm" ]; then
    perm_dec=$((8#$perm))
    [ "$perm_dec" -le "$TARGET_PERM_DEC" ] && perm_ok="yes"
  fi

  echo "${f}|${owner}|${perm}|${owner_ok}|${perm_ok}"
}

take_snapshot_files() {
  local which="$1"
  local tmp=()
  local f rec

  for f in "${CANDIDATE_FILES[@]}"; do
    if [ -f "$f" ]; then
      rec="$(check_one_file "$f")"
      tmp+=("$rec")
    fi
  done

  if [ "${#tmp[@]}" -gt 0 ]; then
    if [ "$which" = "DETECT" ]; then
      DETECT_FILES=("${tmp[@]}")
      FTPUSERS_PRESENT="yes"
    else
      POST_FILES=("${tmp[@]}")
      POST_FTPUSERS_PRESENT="yes"
    fi
  else
    if [ "$which" = "DETECT" ]; then
      DETECT_FILES=()
      FTPUSERS_PRESENT="no"
    else
      POST_FILES=()
      POST_FTPUSERS_PRESENT="no"
    fi
  fi
}

evaluate_status_from_snapshot() {
  local which="$1"
  local arr_name rec path owner perm owner_ok perm_ok
  local any_fail="no"

  if [ "$which" = "DETECT" ]; then
    [ "$FTPUSERS_PRESENT" = "no" ] && { echo "PASS"; return 0; }
    arr_name="DETECT_FILES"
  else
    [ "$POST_FTPUSERS_PRESENT" = "no" ] && { echo "PASS"; return 0; }
    arr_name="POST_FILES"
  fi

  eval "for rec in \"\${${arr_name}[@]}\"; do
    IFS='|' read -r path owner perm owner_ok perm_ok <<< \"\$rec\"
    if [ \"\$owner_ok\" != \"yes\" ] || [ \"\$perm_ok\" != \"yes\" ]; then
      any_fail=\"yes\"
    fi
  done"

  [ "$any_fail" = "yes" ] && echo "FAIL" || echo "PASS"
}

print_detect_result() {
  log "====================== Detect Result ======================"
  if [ "$DETECT_STATUS" = "PASS" ]; then
    log_ok "Detect Status: PASS"
  else
    log_detected "Detect Status: FAIL"
  fi

  if [ "$FTPUSERS_PRESENT" = "yes" ]; then
    log_ok "ftpusers file exists: YES"
  else
    log_ok "ftpusers file exists: NO"
  fi

  if [ "$FTPUSERS_PRESENT" = "yes" ]; then
    local rec path owner perm owner_ok perm_ok perm_dec
    for rec in "${DETECT_FILES[@]}"; do
      IFS='|' read -r path owner perm owner_ok perm_ok <<<"$rec"

      if [ "$owner_ok" = "yes" ]; then
        log_ok "$path owner is root: YES"
      else
        log_detected "$path owner is root: NO ($owner)"
      fi

      if [ -n "$perm" ]; then
        perm_dec=$((8#$perm))
        if [ "$perm_dec" -le "$TARGET_PERM_DEC" ]; then
          log_ok "$path permission <= 640: YES ($perm)"
        else
          log_detected "$path permission <= 640: NO ($perm)"
        fi
      else
        log_detected "$path permission <= 640: NO (unknown)"
      fi
    done
  fi

  log "==========================================================="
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
    *)       DO_REMEDIATE="no" ;;
  esac

  log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

  if [ "$DO_REMEDIATE" = "no" ]; then
    log_info "Remediation skipped by user request."
    return 1
  fi
  return 0
}

print_remediate_result() {
  log "==================== Remediate Result ====================="
  case "$REMEDIATE_STATUS" in
    PASS)    log_ok "Remediate Status: PASS" ;;
    FAIL)    log_detected "Remediate Status: FAIL" ;;
    SKIPPED) log_info "Remediate Status: SKIPPED" ;;
    *)       log_info "Remediate Status: $REMEDIATE_STATUS" ;;
  esac

  if [ "$POST_FTPUSERS_PRESENT" = "yes" ]; then
    log_ok "ftpusers file exists: YES"
  else
    log_ok "ftpusers file exists: NO"
  fi

  if [ "$POST_FTPUSERS_PRESENT" = "yes" ]; then
    local rec path owner perm owner_ok perm_ok perm_dec
    for rec in "${POST_FILES[@]}"; do
      IFS='|' read -r path owner perm owner_ok perm_ok <<<"$rec"

      if [ "$owner_ok" = "yes" ]; then
        log_ok "$path owner is root: YES"
      else
        log_detected "$path owner is root: NO ($owner)"
      fi

      if [ -n "$perm" ]; then
        perm_dec=$((8#$perm))
        if [ "$perm_dec" -le "$TARGET_PERM_DEC" ]; then
          log_ok "$path permission <= 640: YES ($perm)"
        else
          log_detected "$path permission <= 640: NO ($perm)"
        fi
      else
        log_detected "$path permission <= 640: NO (unknown)"
      fi
    done
  fi

  log "==========================================================="
}

remediate() {
  if [ "$DETECT_STATUS" = "PASS" ]; then
    DO_REMEDIATE="no"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    REMEDIATE_STATUS="PASS"
    POST_FILES=("${DETECT_FILES[@]}")
    POST_FTPUSERS_PRESENT="$FTPUSERS_PRESENT"
    return 0
  fi

  if [ "$AUTO_REMEDIATE" = "true" ]; then
    DO_REMEDIATE="yes"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
  else
    if ! prompt_remediation; then
      REMEDIATE_STATUS="SKIPPED"
      POST_FILES=("${DETECT_FILES[@]}")
      POST_FTPUSERS_PRESENT="$FTPUSERS_PRESENT"
      return 0
    fi
  fi

  local rec path owner perm owner_ok perm_ok
  local need_patch="no"

  for rec in "${DETECT_FILES[@]}"; do
    IFS='|' read -r path owner perm owner_ok perm_ok <<<"$rec"
    if [ "$owner_ok" != "yes" ] || [ "$perm_ok" != "yes" ]; then
      need_patch="yes"
      backup "$path"
    else
      log_backup "$path no backup"
    fi
  done

  if [ "$need_patch" != "yes" ]; then
    REMEDIATE_STATUS="PASS"
    POST_FILES=("${DETECT_FILES[@]}")
    POST_FTPUSERS_PRESENT="$FTPUSERS_PRESENT"
    return 0
  fi

  for rec in "${DETECT_FILES[@]}"; do
    IFS='|' read -r path owner perm owner_ok perm_ok <<<"$rec"

    if [ "$owner_ok" != "yes" ]; then
      if chown root:root "$path" 2>/dev/null; then
        log_patched "Changed owner to root: $path"
      else
        log_error "Failed to change owner: $path"
      fi
    fi

    if [ "$perm_ok" != "yes" ]; then
      if chmod 640 "$path" 2>/dev/null; then
        log_patched "Changed permission to 640: $path"
      else
        log_error "Failed to change permission: $path"
      fi
    fi
  done

  take_snapshot_files "POST"
  REMEDIATE_STATUS="$(evaluate_status_from_snapshot "POST")"
}

build_files_json() {
  local -n arr=$1
  local json="[]"
  local i rec path owner perm owner_ok perm_ok
  local path_esc owner_esc perm_esc

  if [ "${#arr[@]}" -eq 0 ]; then
    echo "[]"
    return 0
  fi

  json="["
  for i in "${!arr[@]}"; do
    rec="${arr[$i]}"
    IFS='|' read -r path owner perm owner_ok perm_ok <<<"$rec"

    path_esc="$(json_escape_multiline "$path")"
    owner_esc="$(json_escape_multiline "$owner")"
    perm_esc="$(json_escape_multiline "$perm")"

    [ "$i" -gt 0 ] && json="${json},"
    json="${json}{\"path\":\"${path_esc}\",\"owner\":\"${owner_esc}\",\"perm\":\"${perm_esc}\",\"owner_is_root\":\"${owner_ok}\",\"perm_le_640\":\"${perm_ok}\"}"
  done
  json="${json}]"
  echo "$json"
}

build_backup_json() {
  local json="[]"
  local i b esc

  if [ "${#BACKED_UP_FILES[@]}" -eq 0 ]; then
    echo "[]"
    return 0
  fi

  json="["
  for i in "${!BACKED_UP_FILES[@]}"; do
    b="${BACKED_UP_FILES[$i]}"
    esc="$(json_escape_multiline "$b")"
    [ "$i" -gt 0 ] && json="${json},"
    json="${json}\"${esc}\""
  done
  json="${json}]"
  echo "$json"
}

write_json() {
  local det_files_json post_files_json backup_json
  det_files_json="$(build_files_json DETECT_FILES)"
  post_files_json="$(build_files_json POST_FILES)"
  backup_json="$(build_backup_json)"

  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-6"],
  "check_target": "ftpusers file owner and permission",
  "discussion": "Good: ftpusers access control file is owned by root and permission is 640 or less.\\nVulnerable: ftpusers file owner is not root or permission is greater than 640.",
  "check_content": "Check ftpusers file owner and permission. (e.g., ls -al /etc/ftpusers or /etc/ftpd/ftpusers)",
  "fix_text": "Step 1) Backup the ftpusers file.\\nStep 2) Set owner to root and permission to 640. (chown root:root <file>, chmod 640 <file>)",
  "payload": {
    "severity": "low",
    "port": [],
    "service": ["ftp"],
    "protocol": [],
    "threat": ["Unauthorized modification of FTP access control file", "Unauthorized FTP access"],
    "TTP": ["T1222"],
    "files_checked": ["/etc/ftpusers", "/etc/ftpd/ftpusers", "/etc/vsftpd/ftpusers", "/etc/vsftpd/user_list", "/etc/vsftpd.ftpusers", "/etc/vsftpd.user_list"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "ftpusers_files_present": "$FTPUSERS_PRESENT",
      "ftpusers_files": $det_files_json,
      "backup_files": []
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "ftpusers_files_present": "$POST_FTPUSERS_PRESENT",
      "ftpusers_files": $post_files_json,
      "backup_files": $backup_json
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
  log "           [U-63] ftpusers File Owner and Permission"
  log "============================================================"
  log_info "$TS"
  log_info "assessment file: $ASSESSMENT_FILE"

  take_snapshot_files "DETECT"
  DETECT_STATUS="$(evaluate_status_from_snapshot "DETECT")"
  print_detect_result

  if [ "$DETECT_STATUS" = "PASS" ]; then
    REMEDIATE_STATUS="PASS"
    POST_FILES=("${DETECT_FILES[@]}")
    POST_FTPUSERS_PRESENT="$FTPUSERS_PRESENT"
    write_json
    log_info "ftpusers file owner/permission are properly configured. No change required."
    exit 0
  fi

  remediate
  print_remediate_result
  write_json

  log_info "Log file: $LOG_FILE"
  log_info "Result JSON: $JSON_FILE"

  if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
    log_info "Backup files: $(printf '%s, ' "${BACKED_UP_FILES[@]}" | sed 's/, $//')"
  else
    log_info "Backup files: none"
  fi
}

main

