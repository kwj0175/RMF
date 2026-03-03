#!/bin/bash
# =========================================================================
# KISA Security Check Script - U-64
# FTP root account access restriction (Detect + Remediate)
# =========================================================================

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="${DIR}/logs/U-64.log"
JSON_FILE="${DIR}/results/U-64.json"
BACKUP_DIR="${DIR}/backup/U-64"

AUTO_REMEDIATE="false"
NO_REMEDIATE="false"     # -n 옵션이면 true
DO_REMEDIATE="no"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

FTP_ACTIVE="no"
FTP_TYPE="none"
SERVICE_NAME=""

ROOT_BLOCKED="unknown"
ROOT_BLOCK_FILE=""

POST_ROOT_BLOCKED="unknown"
POST_ROOT_BLOCK_FILE=""

BACKED_UP_FILES=()

ASSESSMENT_FILE="/etc/ftpusers, /etc/ftpd/ftpusers, /etc/vsftpd/ftpusers, /etc/vsftpd/user_list, /etc/vsftpd.ftpusers, /etc/vsftpd.user_list, /etc/vsftpd.conf, /etc/proftpd/proftpd.conf, /etc/proftpd.conf"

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

has_systemctl() { command -v systemctl >/dev/null 2>&1; }

is_service_active() {
  local svc="$1"
  has_systemctl || return 1
  systemctl is-active --quiet "$svc" 2>/dev/null
}

detect_ftp_service() {
  FTP_ACTIVE="no"
  FTP_TYPE="none"
  SERVICE_NAME=""

  if is_service_active vsftpd; then
    FTP_ACTIVE="yes"; FTP_TYPE="VSFTPD"; SERVICE_NAME="vsftpd"; return 0
  fi
  if is_service_active proftpd; then
    FTP_ACTIVE="yes"; FTP_TYPE="PROFTPD"; SERVICE_NAME="proftpd"; return 0
  fi
  if is_service_active pure-ftpd; then
    FTP_ACTIVE="yes"; FTP_TYPE="PURE-FTPD"; SERVICE_NAME="pure-ftpd"; return 0
  fi

  if ss -ltn 2>/dev/null | grep -qE '(:21[[:space:]]|:21$)'; then
    FTP_ACTIVE="yes"; FTP_TYPE="UNKNOWN"; SERVICE_NAME=""
    return 0
  fi

  FTP_ACTIVE="no"; FTP_TYPE="none"; SERVICE_NAME=""
  return 0
}

file_has_root_uncommented() {
  local f="$1"
  [ -r "$f" ] || return 1
  grep -Ev '^[[:space:]]*#' "$f" 2>/dev/null | grep -Eq '^[[:space:]]*root[[:space:]]*$'
}

file_has_root_commented() {
  local f="$1"
  [ -r "$f" ] || return 1
  grep -Eq '^[[:space:]]*#[[:space:]]*root[[:space:]]*$' "$f" 2>/dev/null
}

detect_root_block_status() {
  ROOT_BLOCKED="unknown"
  ROOT_BLOCK_FILE=""

  if [ "$FTP_ACTIVE" = "no" ]; then
    ROOT_BLOCKED="yes"
    ROOT_BLOCK_FILE=""
    return 0
  fi

  if [ "$FTP_TYPE" = "PROFTPD" ]; then
    local conf=""
    if [ -f /etc/proftpd/proftpd.conf ]; then conf="/etc/proftpd/proftpd.conf"; fi
    if [ -z "$conf" ] && [ -f /etc/proftpd.conf ]; then conf="/etc/proftpd.conf"; fi

    if [ -z "$conf" ]; then
      ROOT_BLOCKED="unknown"
      ROOT_BLOCK_FILE=""
      return 0
    fi

    if grep -Ev '^[[:space:]]*#' "$conf" 2>/dev/null | grep -Eq '^[[:space:]]*RootLogin[[:space:]]+off([[:space:]]|$)'; then
      ROOT_BLOCKED="yes"
      ROOT_BLOCK_FILE="$conf"
    else
      ROOT_BLOCKED="no"
      ROOT_BLOCK_FILE="$conf"
    fi
    return 0
  fi

  local candidates=(
    "/etc/ftpusers"
    "/etc/ftpd/ftpusers"
    "/etc/vsftpd/ftpusers"
    "/etc/vsftpd/user_list"
    "/etc/vsftpd.ftpusers"
    "/etc/vsftpd.user_list"
  )

  local any="no"
  local f
  for f in "${candidates[@]}"; do
    if [ -f "$f" ]; then
      any="yes"
      if file_has_root_uncommented "$f"; then
        ROOT_BLOCKED="yes"
        ROOT_BLOCK_FILE="$f"
        return 0
      fi
    fi
  done

  if [ "$any" = "no" ]; then
    ROOT_BLOCKED="unknown"
    ROOT_BLOCK_FILE=""
  else
    ROOT_BLOCKED="no"
    ROOT_BLOCK_FILE=""
  fi
  return 0
}

print_detect_result() {
  log "====================== Detect Result ======================"

  if [ "$DETECT_STATUS" = "PASS" ]; then
    log_ok "Detect Status: PASS"
  else
    log_detected "Detect Status: FAIL"
  fi

  if [ "$FTP_ACTIVE" = "yes" ]; then
    if [ "$DETECT_STATUS" = "FAIL" ]; then
      log_detected "FTP service active: YES"
    else
      log_ok "FTP service active: YES"
    fi
  else
    log_ok "FTP service active: NO"
  fi

  log_ok "FTP service type: $FTP_TYPE"

  if [ "$FTP_ACTIVE" = "no" ]; then
    log_ok "root login blocked: YES (FTP service inactive)"
  else
    case "$ROOT_BLOCKED" in
      yes) log_ok "root login blocked: YES" ;;
      no)  log_detected "root login blocked: NO" ;;
      *)   log_detected "root login blocked: UNKNOWN" ;;
    esac
  fi

  if [ -n "$ROOT_BLOCK_FILE" ]; then
    log_ok "checked config/file: $ROOT_BLOCK_FILE"
  fi

  log "==========================================================="
}

detect() {
  detect_ftp_service
  detect_root_block_status

  if [ "$FTP_ACTIVE" = "no" ]; then
    DETECT_STATUS="PASS"
  else
    if [ "$ROOT_BLOCKED" = "yes" ]; then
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

ensure_root_in_file() {
  local f="$1"

  if [ -f "$f" ]; then
    backup "$f"
  else
    log_backup "$f no backup"
    : > "$f" 2>/dev/null || return 1
  fi

  if file_has_root_uncommented "$f"; then
    return 0
  fi

  if file_has_root_commented "$f"; then
    sed -i -E 's/^[[:space:]]*#[[:space:]]*root[[:space:]]*$/root/' "$f" 2>/dev/null || true
    log_patched "Uncommented root in deny list: $f"
    return 0
  fi

  printf '\nroot\n' >> "$f" 2>/dev/null || return 1
  log_patched "Added root to deny list: $f"
  return 0
}

patch_proftpd_rootlogin_off() {
  local conf=""
  if [ -f /etc/proftpd/proftpd.conf ]; then conf="/etc/proftpd/proftpd.conf"; fi
  if [ -z "$conf" ] && [ -f /etc/proftpd.conf ]; then conf="/etc/proftpd.conf"; fi

  if [ -z "$conf" ]; then
    log_error "ProFTPD config not found. Manual fix required."
    log_info "Reason: Cannot determine where to set RootLogin off without a config file."
    return 1
  fi

  backup "$conf"

  if grep -Ev '^[[:space:]]*#' "$conf" 2>/dev/null | grep -Eq '^[[:space:]]*RootLogin[[:space:]]+on([[:space:]]|$)'; then
    sed -i -E 's/^[[:space:]]*RootLogin[[:space:]]+on([[:space:]]|$)/RootLogin off\1/' "$conf" 2>/dev/null || true
    log_patched "Changed RootLogin on -> off: $conf"
  elif ! grep -Ev '^[[:space:]]*#' "$conf" 2>/dev/null | grep -Eq '^[[:space:]]*RootLogin[[:space:]]+off([[:space:]]|$)'; then
    printf '\nRootLogin off\n' >> "$conf" 2>/dev/null || true
    log_patched "Added RootLogin off: $conf"
  fi

  return 0
}

restart_service_if_possible() {
  local svc="$1"
  [ -n "$svc" ] || return 0
  has_systemctl || return 0
  systemctl restart "$svc" 2>/dev/null || true
}

print_remediate_result() {
  log "==================== Remediate Result ======================"

  case "$REMEDIATE_STATUS" in
    PASS)    log_ok "Remediate Status: PASS" ;;
    FAIL)    log_detected "Remediate Status: FAIL" ;;
    SKIPPED) log_info "Remediate Status: SKIPPED" ;;
    *)       log_info "Remediate Status: $REMEDIATE_STATUS" ;;
  esac

  if [ "$FTP_ACTIVE" = "yes" ]; then
    case "$POST_ROOT_BLOCKED" in
      yes) log_ok "root login blocked: YES" ;;
      no)  log_detected "root login blocked: NO" ;;
      *)   log_detected "root login blocked: UNKNOWN" ;;
    esac
  else
    log_ok "root login blocked: YES (FTP service inactive)"
  fi

  if [ -n "$POST_ROOT_BLOCK_FILE" ]; then
    log_ok "checked config/file: $POST_ROOT_BLOCK_FILE"
  fi

  log "============================================================"
}

remediate() {
  if [ "$DETECT_STATUS" = "PASS" ]; then
    DO_REMEDIATE="no"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    REMEDIATE_STATUS="PASS"
    return 0
  fi

  if [ "$AUTO_REMEDIATE" = "true" ]; then
    DO_REMEDIATE="yes"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
  else
    if ! prompt_remediation; then
      REMEDIATE_STATUS="SKIPPED"
      POST_ROOT_BLOCKED="$ROOT_BLOCKED"
      POST_ROOT_BLOCK_FILE="$ROOT_BLOCK_FILE"
      return 0
    fi
  fi

  if [ "$FTP_TYPE" = "PROFTPD" ]; then
    if ! patch_proftpd_rootlogin_off; then
      REMEDIATE_STATUS="FAIL"
      detect_root_block_status
      POST_ROOT_BLOCKED="$ROOT_BLOCKED"
      POST_ROOT_BLOCK_FILE="$ROOT_BLOCK_FILE"
      return 1
    fi
    restart_service_if_possible "$SERVICE_NAME"
  else
    local target=""
    if [ -n "$ROOT_BLOCK_FILE" ] && [ -f "$ROOT_BLOCK_FILE" ]; then
      target="$ROOT_BLOCK_FILE"
    else
      local candidates=(
        "/etc/ftpusers"
        "/etc/ftpd/ftpusers"
        "/etc/vsftpd/ftpusers"
        "/etc/vsftpd/user_list"
        "/etc/vsftpd.ftpusers"
        "/etc/vsftpd.user_list"
      )
      local f
      for f in "${candidates[@]}"; do
        if [ -f "$f" ]; then
          target="$f"
          break
        fi
      done
      [ -n "$target" ] || target="/etc/ftpusers"
    fi

    if ! ensure_root_in_file "$target"; then
      log_error "Failed to update deny list file: $target"
      REMEDIATE_STATUS="FAIL"
      detect_root_block_status
      POST_ROOT_BLOCKED="$ROOT_BLOCKED"
      POST_ROOT_BLOCK_FILE="$ROOT_BLOCK_FILE"
      return 1
    fi
    restart_service_if_possible "$SERVICE_NAME"
  fi

  detect_root_block_status
  POST_ROOT_BLOCKED="$ROOT_BLOCKED"
  POST_ROOT_BLOCK_FILE="$ROOT_BLOCK_FILE"

  if [ "$FTP_ACTIVE" = "no" ]; then
    REMEDIATE_STATUS="PASS"
  else
    if [ "$POST_ROOT_BLOCKED" = "yes" ]; then
      REMEDIATE_STATUS="PASS"
    else
      REMEDIATE_STATUS="FAIL"
    fi
  fi

  return 0
}

write_json() {
  local backed="[]"
  local i b

  if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
    backed="["
    for i in "${!BACKED_UP_FILES[@]}"; do
      b="$(json_escape_multiline "${BACKED_UP_FILES[$i]}")"
      [ "$i" -gt 0 ] && backed="${backed},"
      backed="${backed}\"${b}\""
    done
    backed="${backed}]"
  fi

  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["SC-7"],
  "check_target": "FTP root account access restriction",
  "discussion": "Good: FTP service is disabled, or if enabled, root login is blocked.\\nVulnerable: FTP service is enabled and root login is allowed.",
  "check_content": "Check whether FTP service is active and verify root login is blocked by ftpusers/user_list deny settings (or ProFTPD RootLogin off).",
  "fix_text": "If FTP is used, block direct root login.\\n- vsftpd/pure-ftpd/general: add or uncomment 'root' in ftpusers/user_list deny file(s).\\n- proftpd: set 'RootLogin off' in proftpd configuration and restart the service.",
  "payload": {
    "severity": "medium",
    "port": [21],
    "service": ["ftp", "vsftpd", "proftpd", "pure-ftpd"],
    "protocol": ["TCP"],
    "threat": ["Credential sniffing over cleartext", "Root account compromise"],
    "TTP": ["T1040", "T1078", "T1110"],
    "files_checked": ["/etc/ftpusers", "/etc/ftpd/ftpusers", "/etc/vsftpd/ftpusers", "/etc/vsftpd/user_list", "/etc/vsftpd.ftpusers", "/etc/vsftpd.user_list", "/etc/vsftpd.conf", "/etc/proftpd/proftpd.conf", "/etc/proftpd.conf"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "ftp_service_active": "$FTP_ACTIVE",
      "ftp_service_type": "$FTP_TYPE",
      "root_login_blocked": "$ROOT_BLOCKED",
      "checked_file": "$(json_escape_multiline "$ROOT_BLOCK_FILE")",
      "backup_files": []
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "ftp_service_active": "$FTP_ACTIVE",
      "ftp_service_type": "$FTP_TYPE",
      "root_login_blocked": "$POST_ROOT_BLOCKED",
      "checked_file": "$(json_escape_multiline "$POST_ROOT_BLOCK_FILE")",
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
  log "          [U-64] FTP Root Account Access Restriction"
  log "============================================================"
  log_info "$TS"
  log_info "assessment file: $ASSESSMENT_FILE"

  detect

  if [ "$DETECT_STATUS" = "PASS" ]; then
    REMEDIATE_STATUS="PASS"
    POST_ROOT_BLOCKED="$ROOT_BLOCKED"
    POST_ROOT_BLOCK_FILE="$ROOT_BLOCK_FILE"
    write_json
    log_info "FTP service is disabled or root login is already blocked. No change required."
    return 0
  fi

  remediate
  print_remediate_result
  write_json

  log_info "Log file: $LOG_FILE"
  log_info "Result JSON: $JSON_FILE"

  if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
    local joined=""
    local i
    for i in "${!BACKED_UP_FILES[@]}"; do
      [ "$i" -gt 0 ] && joined+=", "
      joined+="${BACKED_UP_FILES[$i]}"
    done
    log_info "Backup files: $joined"
  else
    log_info "Backup files: none"
  fi
}

main

