#!/bin/bash
# =========================================================================
# KISA Security Check Script - U-61
# FTP Service Check (Detect + Remediate)
# =========================================================================

# -------------------------------------------------------------------------
# 0) 변수/경로 정의
# -------------------------------------------------------------------------
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="${DIR}/logs/U-61.log"
JSON_FILE="${DIR}/results/U-61.json"
BACKUP_DIR="${DIR}/backup/U-61"

AUTO_REMEDIATE="false"   # -r/-y 옵션이면 true
NO_REMEDIATE="false"     # -n 옵션이면 true
DO_REMEDIATE="no"

# 점검/조치 상태
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

# Detect 스냅샷(탐지 단계 값 고정)
DETECT_FTP_PROCS=""
DETECT_FTP_PROCS_FOUND="no"
DETECT_PORT21_LISTEN="no"
DETECT_INETD_FTP_LINE="no"
DETECT_XINETD_FTP_ENABLED="no"
DETECT_SYSTEMD_VSFTPD="inactive"
DETECT_SYSTEMD_PROFTPD="inactive"
DETECT_SYSTEMD_PUREFTPD="inactive"

# Post 스냅샷(조치 이후 재탐지 값)
POST_FTP_PROCS=""
POST_FTP_PROCS_FOUND="no"
POST_PORT21_LISTEN="no"
POST_INETD_FTP_LINE="no"
POST_XINETD_FTP_ENABLED="no"
POST_SYSTEMD_VSFTPD="inactive"
POST_SYSTEMD_PROFTPD="inactive"
POST_SYSTEMD_PUREFTPD="inactive"

# 백업 파일 기록
BACKED_UP_FILES=()

ASSESSMENT_FILE="/etc/inetd.conf, /etc/xinetd.d/ftp"

# -------------------------------------------------------------------------
# 1) 로그/에러/백업 함수 정의
# -------------------------------------------------------------------------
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

# -------------------------------------------------------------------------
# 2) 매개변수 처리
# -------------------------------------------------------------------------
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

# -------------------------------------------------------------------------
# 3) Detect 스냅샷/판정 함수
# -------------------------------------------------------------------------
has_systemctl() { command -v systemctl >/dev/null 2>&1; }

systemd_unit_exists() {
  has_systemctl || return 1
  systemctl list-unit-files --type=service --no-pager 2>/dev/null | awk '{print $1}' | grep -qx "${1}.service"
}

take_snapshot() {
  local prefix="$1"

  local procs procs_found port21 inetd_line xinetd_enabled
  local s_vsftpd="inactive" s_proftpd="inactive" s_pureftpd="inactive"

  # egrep(deprecated) -> grep -E
  procs="$(ps -ef | grep -E 'vsftpd|proftpd|pure-ftpd|in\.ftpd|(^|[[:space:]])ftpd([[:space:]]|$)' | grep -v '[g]rep' || true)"
  procs_found="no"; [ -n "$procs" ] && procs_found="yes"

  port21="no"
  if ss -ltn 2>/dev/null | grep -qE '(:21[[:space:]]|:21$)'; then port21="yes"; fi

  inetd_line="no"
  if [ -r /etc/inetd.conf ]; then
    if grep -Ev '^[[:space:]]*#' /etc/inetd.conf | grep -Eq '(^|[[:space:]])ftp([[:space:]]|$)'; then
      inetd_line="yes"
    fi
  fi

  xinetd_enabled="no"
  if [ -r /etc/xinetd.d/ftp ]; then
    if grep -Eq '^[[:space:]]*disable[[:space:]]*=[[:space:]]*no' /etc/xinetd.d/ftp; then
      xinetd_enabled="yes"
    fi
  fi

  if has_systemctl; then
    if systemd_unit_exists vsftpd; then
      systemctl is-active --quiet vsftpd 2>/dev/null && s_vsftpd="active"
      systemctl is-enabled --quiet vsftpd 2>/dev/null && s_vsftpd="enabled"
    fi
    if systemd_unit_exists proftpd; then
      systemctl is-active --quiet proftpd 2>/dev/null && s_proftpd="active"
      systemctl is-enabled --quiet proftpd 2>/dev/null && s_proftpd="enabled"
    fi
    if systemd_unit_exists pure-ftpd; then
      systemctl is-active --quiet pure-ftpd 2>/dev/null && s_pureftpd="active"
      systemctl is-enabled --quiet pure-ftpd 2>/dev/null && s_pureftpd="enabled"
    fi
  fi

  printf -v "${prefix}_FTP_PROCS" '%s' "$procs"
  printf -v "${prefix}_FTP_PROCS_FOUND" '%s' "$procs_found"
  printf -v "${prefix}_PORT21_LISTEN" '%s' "$port21"
  printf -v "${prefix}_INETD_FTP_LINE" '%s' "$inetd_line"
  printf -v "${prefix}_XINETD_FTP_ENABLED" '%s' "$xinetd_enabled"
  printf -v "${prefix}_SYSTEMD_VSFTPD" '%s' "$s_vsftpd"
  printf -v "${prefix}_SYSTEMD_PROFTPD" '%s' "$s_proftpd"
  printf -v "${prefix}_SYSTEMD_PUREFTPD" '%s' "$s_pureftpd"
}

is_ftp_active_from_snapshot() {
  local p="$1"
  local procs_found port inetd xinetd vs pft pf

  procs_found="$(eval "echo \${${p}_FTP_PROCS_FOUND}")"
  port="$(eval "echo \${${p}_PORT21_LISTEN}")"
  inetd="$(eval "echo \${${p}_INETD_FTP_LINE}")"
  xinetd="$(eval "echo \${${p}_XINETD_FTP_ENABLED}")"
  vs="$(eval "echo \${${p}_SYSTEMD_VSFTPD}")"
  pft="$(eval "echo \${${p}_SYSTEMD_PROFTPD}")"
  pf="$(eval "echo \${${p}_SYSTEMD_PUREFTPD}")"

  if [ "$procs_found" = "yes" ] || [ "$port" = "yes" ] || [ "$inetd" = "yes" ] || [ "$xinetd" = "yes" ] || \
     [ "$vs" != "inactive" ] || [ "$pft" != "inactive" ] || [ "$pf" != "inactive" ]; then
    return 0
  fi
  return 1
}

print_detect_result() {
  log "====================== Detect Result ======================="
  if [ "$DETECT_STATUS" = "PASS" ]; then
    log_ok "Detect Status: PASS"
  else
    log_detected "Detect Status: FAIL"
  fi

  if [ "$DETECT_FTP_PROCS_FOUND" = "yes" ]; then
    log_detected "FTP-related processes found: YES"
  else
    log_ok "FTP-related processes found: NO"
  fi

  if [ "$DETECT_PORT21_LISTEN" = "yes" ]; then
    log_detected "Port 21 listening: YES"
  else
    log_ok "Port 21 listening: NO"
  fi

  if [ "$DETECT_INETD_FTP_LINE" = "yes" ]; then
    log_detected "/etc/inetd.conf ftp line active: YES"
  else
    log_ok "/etc/inetd.conf ftp line active: NO"
  fi

  if [ "$DETECT_XINETD_FTP_ENABLED" = "yes" ]; then
    log_detected "/etc/xinetd.d/ftp disable=no: YES"
  else
    log_ok "/etc/xinetd.d/ftp disable=no: NO"
  fi

  if [ "$DETECT_SYSTEMD_VSFTPD" != "inactive" ]; then log_detected "systemd vsftpd: $DETECT_SYSTEMD_VSFTPD"; else log_ok "systemd vsftpd: inactive"; fi
  if [ "$DETECT_SYSTEMD_PROFTPD" != "inactive" ]; then log_detected "systemd proftpd: $DETECT_SYSTEMD_PROFTPD"; else log_ok "systemd proftpd: inactive"; fi
  if [ "$DETECT_SYSTEMD_PUREFTPD" != "inactive" ]; then log_detected "systemd pure-ftpd: $DETECT_SYSTEMD_PUREFTPD"; else log_ok "systemd pure-ftpd: inactive"; fi
  log "============================================================"
}

detect() {
  take_snapshot "DETECT"
  if is_ftp_active_from_snapshot "DETECT"; then
    DETECT_STATUS="FAIL"
  else
    DETECT_STATUS="PASS"
  fi
  print_detect_result
}

# -------------------------------------------------------------------------
# 4) Remediate 함수
# -------------------------------------------------------------------------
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

pre_backup_targets() {
  if [ "$DETECT_INETD_FTP_LINE" = "yes" ]; then
    backup "/etc/inetd.conf"
  else
    log_backup "/etc/inetd.conf no backup"
  fi

  if [ "$DETECT_XINETD_FTP_ENABLED" = "yes" ]; then
    backup "/etc/xinetd.d/ftp"
  else
    log_backup "/etc/xinetd.d/ftp no backup"
  fi
}

stop_disable_mask_service() {
  local svc="$1"

  if has_systemctl && systemd_unit_exists "$svc"; then
    systemctl stop "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
    systemctl mask "$svc" 2>/dev/null || true
    log_patched "Stopped/disabled/masked systemd service: $svc"
    return 0
  fi

  if command -v service >/dev/null 2>&1; then
    service "$svc" stop 2>/dev/null || true
    log_patched "Stopped service (fallback): $svc"
    return 0
  fi

  if [ -x "/etc/init.d/$svc" ]; then
    "/etc/init.d/$svc" stop 2>/dev/null || true
    log_patched "Stopped init.d service: $svc"
    return 0
  fi

  log_info "Service not found (skip): $svc"
  return 1
}

patch_inetd_conf() {
  local f="/etc/inetd.conf"
  [ -r "$f" ] || return 0

  if grep -Ev '^[[:space:]]*#' "$f" | grep -Eq '(^|[[:space:]])ftp([[:space:]]|$)'; then
    sed -i -E 's/^([[:space:]]*)ftp([[:space:]].*)/\1#ftp\2/' "$f" || true
    log_patched "Commented out ftp lines in /etc/inetd.conf"

    if has_systemctl; then
      systemctl restart inetd 2>/dev/null || systemctl restart openbsd-inetd 2>/dev/null || true
    fi
    if command -v service >/dev/null 2>&1; then
      service inetd restart 2>/dev/null || true
      service openbsd-inetd restart 2>/dev/null || true
    fi
  fi
}

patch_xinetd_ftp() {
  local f="/etc/xinetd.d/ftp"
  [ -r "$f" ] || return 0

  if grep -Eq '^[[:space:]]*disable[[:space:]]*=[[:space:]]*no' "$f"; then
    sed -i -E 's/^[[:space:]]*disable[[:space:]]*=[[:space:]]*no/        disable = yes/' "$f" || true
    log_patched "Set disable=yes in /etc/xinetd.d/ftp"

    if has_systemctl; then systemctl restart xinetd 2>/dev/null || true; fi
    if command -v service >/dev/null 2>&1; then service xinetd restart 2>/dev/null || true; fi
  fi
}

kill_port21_listeners_if_ftp() {
  if ! ss -ltnp 2>/dev/null | grep -qE '(:21[[:space:]]|:21$)'; then
    return 0
  fi

  log_info "Port 21 still listening. Trying to terminate FTP-related listeners..."
  local pids pid comm
  pids="$(ss -ltnp 2>/dev/null | grep -E '(:21[[:space:]]|:21$)' | grep -o 'pid=[0-9]\+' | cut -d= -f2 | sort -u || true)"
  [ -n "$pids" ] || { log_error "Could not extract PID(s) for port 21. Manual investigation needed."; return 1; }

  for pid in $pids; do
    comm="$(ps -p "$pid" -o comm= 2>/dev/null | tr -d ' ' || true)"
    case "$comm" in
      vsftpd|proftpd|pure-ftpd|in.ftpd|ftpd)
        kill -TERM "$pid" 2>/dev/null || true
        sleep 1
        kill -KILL "$pid" 2>/dev/null || true
        log_patched "Killed FTP listener on port 21: PID=$pid (comm=$comm)"
        ;;
      *)
        log_error "Port 21 listener is not a known FTP daemon (PID=$pid, comm=$comm). Not killing automatically."
        log_info "Reason: To prevent unintended service disruption, unknown listeners require manual confirmation."
        ;;
    esac
  done
}

print_remediate_result() {
  log "==================== Remediate Result ======================"
  case "$REMEDIATE_STATUS" in
    PASS)    log_ok "Remediate Status: PASS" ;;
    FAIL)    log_detected "Remediate Status: FAIL" ;;
    SKIPPED) log_info "Remediate Status: SKIPPED" ;;
    *)       log_info "Remediate Status: $REMEDIATE_STATUS" ;;
  esac

  if [ "$POST_FTP_PROCS_FOUND" = "yes" ]; then log_detected "FTP-related processes found: YES"; else log_ok "FTP-related processes found: NO"; fi
  if [ "$POST_PORT21_LISTEN" = "yes" ]; then log_detected "Port 21 listening: YES"; else log_ok "Port 21 listening: NO"; fi
  if [ "$POST_INETD_FTP_LINE" = "yes" ]; then log_detected "/etc/inetd.conf ftp line active: YES"; else log_ok "/etc/inetd.conf ftp line active: NO"; fi
  if [ "$POST_XINETD_FTP_ENABLED" = "yes" ]; then log_detected "/etc/xinetd.d/ftp disable=no: YES"; else log_ok "/etc/xinetd.d/ftp disable=no: NO"; fi

  if [ "$POST_SYSTEMD_VSFTPD" != "inactive" ]; then log_detected "systemd vsftpd: $POST_SYSTEMD_VSFTPD"; else log_ok "systemd vsftpd: inactive"; fi
  if [ "$POST_SYSTEMD_PROFTPD" != "inactive" ]; then log_detected "systemd proftpd: $POST_SYSTEMD_PROFTPD"; else log_ok "systemd proftpd: inactive"; fi
  if [ "$POST_SYSTEMD_PUREFTPD" != "inactive" ]; then log_detected "systemd pure-ftpd: $POST_SYSTEMD_PUREFTPD"; else log_ok "systemd pure-ftpd: inactive"; fi
  log "============================================================"
}

remediate() {
  if [ "$DETECT_STATUS" = "PASS" ]; then
    DO_REMEDIATE="no"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    REMEDIATE_STATUS="PASS"

    POST_FTP_PROCS="$DETECT_FTP_PROCS"
    POST_FTP_PROCS_FOUND="$DETECT_FTP_PROCS_FOUND"
    POST_PORT21_LISTEN="$DETECT_PORT21_LISTEN"
    POST_INETD_FTP_LINE="$DETECT_INETD_FTP_LINE"
    POST_XINETD_FTP_ENABLED="$DETECT_XINETD_FTP_ENABLED"
    POST_SYSTEMD_VSFTPD="$DETECT_SYSTEMD_VSFTPD"
    POST_SYSTEMD_PROFTPD="$DETECT_SYSTEMD_PROFTPD"
    POST_SYSTEMD_PUREFTPD="$DETECT_SYSTEMD_PUREFTPD"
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
      return 0
    fi
  fi

  pre_backup_targets

  stop_disable_mask_service "vsftpd" || true
  stop_disable_mask_service "proftpd" || true
  stop_disable_mask_service "pure-ftpd" || true

  patch_inetd_conf
  patch_xinetd_ftp
  kill_port21_listeners_if_ftp

  take_snapshot "POST"
  if is_ftp_active_from_snapshot "POST"; then
    REMEDIATE_STATUS="FAIL"
  else
    REMEDIATE_STATUS="PASS"
  fi
}

# -------------------------------------------------------------------------
# 5) JSON 저장
# -------------------------------------------------------------------------
write_json() {
  local det_proc_escaped post_proc_escaped
  det_proc_escaped="$(json_escape_multiline "$DETECT_FTP_PROCS")"
  post_proc_escaped="$(json_escape_multiline "$POST_FTP_PROCS")"

  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-6"],
  "check_target": "FTP service check",
  "discussion": "Good: FTP service is disabled.\\nVulnerable: FTP service is active.",
  "check_content": "Check FTP daemon processes (vsftpd/proftpd/in.ftpd/pure-ftpd), port 21 listening, and inetd/xinetd ftp configuration.",
  "fix_text": "Step 1) Stop/disable FTP daemons (vsftpd/proftpd/pure-ftpd).\\nStep 2) Comment out ftp service lines in /etc/inetd.conf if present.\\nStep 3) If /etc/xinetd.d/ftp exists and disable=no, set disable=yes and restart xinetd/inetd.",
  "payload": {
    "severity": "medium",
    "port": [21],
    "service": ["ftp", "vsftpd", "proftpd", "inetd", "xinetd"],
    "protocol": ["TCP"],
    "threat": ["Cleartext credential exposure", "Traffic sniffing", "Brute force against login"],
    "TTP": ["T1040", "T1110", "T1021"],
    "files_checked": ["/etc/inetd.conf", "/etc/xinetd.d/ftp"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "ftp_processes_found": "$DETECT_FTP_PROCS_FOUND",
      "ftp_process_list": "$det_proc_escaped",
      "port21_listening": "$DETECT_PORT21_LISTEN",
      "inetd_ftp_line": "$DETECT_INETD_FTP_LINE",
      "xinetd_ftp_enabled": "$DETECT_XINETD_FTP_ENABLED",
      "systemd_vsftpd": "$DETECT_SYSTEMD_VSFTPD",
      "systemd_proftpd": "$DETECT_SYSTEMD_PROFTPD",
      "systemd_pure_ftpd": "$DETECT_SYSTEMD_PUREFTPD"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "ftp_processes_found": "$POST_FTP_PROCS_FOUND",
      "ftp_process_list": "$post_proc_escaped",
      "port21_listening": "$POST_PORT21_LISTEN",
      "inetd_ftp_line": "$POST_INETD_FTP_LINE",
      "xinetd_ftp_enabled": "$POST_XINETD_FTP_ENABLED",
      "systemd_vsftpd": "$POST_SYSTEMD_VSFTPD",
      "systemd_proftpd": "$POST_SYSTEMD_PROFTPD",
      "systemd_pure_ftpd": "$POST_SYSTEMD_PUREFTPD"
    }
  ]
}
EOF
}

# -------------------------------------------------------------------------
# 6) Main
# -------------------------------------------------------------------------
main() {
  init_path

  if [ "$EUID" -ne 0 ]; then
    log_error "Root privileges are required. (sudo bash $0)"
    exit 1
  fi

  log "============================================================"
  log "                 [U-61] FTP Service Check"
  log "============================================================"
  log_info "$TS"
  log_info "assessment file: $ASSESSMENT_FILE"

  detect

  if [ "$DETECT_STATUS" = "PASS" ]; then
    remediate
    write_json
    log_info "No FTP service is active. No change required."
    return 0
  fi

  remediate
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
