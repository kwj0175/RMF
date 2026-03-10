#!/bin/bash
# =========================================================================
# KISA Security Check Script - U-68
# Logon Warning Message Check (Detect + Remediate)
# =========================================================================

# -------------------------------------------------------------------------
# 0) 변수/경로 정의
# -------------------------------------------------------------------------
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="${DIR}/logs/U-68.log"
JSON_FILE="${DIR}/results/U-68.json"
BACKUP_DIR="${DIR}/backup/U-68"

AUTO_REMEDIATE="false"
NO_REMEDIATE="false"     # -n 옵션이면 true
DO_REMEDIATE="no"

MARKER="KISA-U-68"
ASSESSMENT_FILE="/etc/motd, /etc/issue.net, FTP/SMTP/DNS config"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

FILE_MOTD="/etc/motd"
FILE_ISSUE_NET="/etc/issue.net"
FILE_VSFTPD=""
FILE_SENDMAIL_CF="/etc/mail/sendmail.cf"
FILE_NAMED=""

DETECT_MOTD_EXISTS="no"
DETECT_MOTD_SET="no"
DETECT_ISSUE_EXISTS="no"
DETECT_ISSUE_SET="no"
DETECT_ISSUE_INFO_LEAK="no"   # issue.net의 \s \r \v \m 등 노출 패턴

DETECT_VSFTPD_APPLICABLE="no"
DETECT_VSFTPD_EXISTS="no"
DETECT_VSFTPD_SET="no"

DETECT_SENDMAIL_APPLICABLE="no"
DETECT_SENDMAIL_EXISTS="no"
DETECT_SENDMAIL_SET="no"

DETECT_DNS_APPLICABLE="no"
DETECT_DNS_EXISTS="no"
DETECT_DNS_SET="no"

POST_MOTD_EXISTS="no"
POST_MOTD_SET="no"
POST_ISSUE_EXISTS="no"
POST_ISSUE_SET="no"
POST_ISSUE_INFO_LEAK="no"

POST_VSFTPD_APPLICABLE="no"
POST_VSFTPD_EXISTS="no"
POST_VSFTPD_SET="no"

POST_SENDMAIL_APPLICABLE="no"
POST_SENDMAIL_EXISTS="no"
POST_SENDMAIL_SET="no"

POST_DNS_APPLICABLE="no"
POST_DNS_EXISTS="no"
POST_DNS_SET="no"

BACKED_UP_FILES=()

BANNER_TEXT=$(cat <<'EOF'
******************************************************************
* WARNING: Authorized access only.                               *
* Unauthorized use is prohibited. All activity may be monitored.  *
******************************************************************
EOF
)

BANNER_ONE_LINE="WARNING: Authorized access only. Unauthorized use is prohibited. Activity may be monitored. (KISA-U-68)"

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
log_info()     { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
log_ok()       { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_error()    { echo -e "\033[31m\033[1m[ERROR] $*\033[0m"; log_file "[ERROR] $*"; }
log_backup()   { echo -e "\033[37m[BACKUP] $*\033[0m"; log_file "[BACKUP] $*"; }
log_patched()  { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup() {
  local src="$1"
  local ts base name dst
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
has_cmd() { command -v "$1" >/dev/null 2>&1; }

pick_file() {
  local f
  for f in "$@"; do
    [ -f "$f" ] && { echo "$f"; return 0; }
  done
  echo ""
  return 1
}

file_has_content() {
  local f="$1"
  [ -f "$f" ] && [ -s "$f" ]
}

issue_has_info_leak() {
  local f="$1"
  [ -f "$f" ] || return 1
  grep -qE '\\(s|r|v|m)\b' "$f"
}

detect_vsftpd_banner() {
  local conf="$1"
  [ -f "$conf" ] || return 1

  local line bf
  line="$(grep -iE '^[[:space:]]*(ftpd_banner|banner_file)[[:space:]]*=' "$conf" 2>/dev/null | tail -n 1 || true)"
  [ -n "$line" ] || return 1

  bf="$(echo "$line" | sed -nE 's/^[[:space:]]*banner_file[[:space:]]*=[[:space:]]*"?([^"#]+)"?.*$/\1/ip')"
  bf="$(echo "$bf" | sed 's/[[:space:]]*$//')"
  if [ -n "$bf" ]; then
    file_has_content "$bf"
  else
    return 0  # ftpd_banner 인라인 값 존재
  fi
}

detect_sendmail_banner() {
  local f="$1"
  [ -f "$f" ] || return 1
  grep -qiE '^[[:space:]]*O[[:space:]]*Smtp(GreetingMessage|[[:space:]]+GreetingMessage)[[:space:]]*=' "$f"
}

detect_dns_banner() {
  local f="$1"
  file_has_content "$f"
}

take_snapshot() {
  local prefix="$1"

  FILE_VSFTPD="$(pick_file /etc/vsftpd.conf /etc/vsftpd/vsftpd.conf)"
  FILE_NAMED="$(pick_file /etc/bind/named.conf /etc/named.conf)"

  local motd_exists="no" motd_set="no"
  local issue_exists="no" issue_set="no" issue_leak="no"

  local vs_app="no" vs_exists="no" vs_set="no"
  local sm_app="no" sm_exists="no" sm_set="no"
  local dns_app="no" dns_exists="no" dns_set="no"

  [ -f "$FILE_MOTD" ] && motd_exists="yes"
  [ -f "$FILE_ISSUE_NET" ] && issue_exists="yes"

  [ "$motd_exists" = "yes" ] && file_has_content "$FILE_MOTD" && motd_set="yes"
  [ "$issue_exists" = "yes" ] && file_has_content "$FILE_ISSUE_NET" && issue_set="yes"
  [ "$issue_exists" = "yes" ] && issue_has_info_leak "$FILE_ISSUE_NET" && issue_leak="yes"

  if [ -n "$FILE_VSFTPD" ] || has_cmd vsftpd; then vs_app="yes"; fi
  if [ -n "$FILE_VSFTPD" ] && [ -f "$FILE_VSFTPD" ]; then
    vs_exists="yes"
    detect_vsftpd_banner "$FILE_VSFTPD" && vs_set="yes"
  fi

  if [ -f "$FILE_SENDMAIL_CF" ] || has_cmd sendmail; then sm_app="yes"; fi
  if [ -f "$FILE_SENDMAIL_CF" ]; then
    sm_exists="yes"
    detect_sendmail_banner "$FILE_SENDMAIL_CF" && sm_set="yes"
  fi

  if [ -n "$FILE_NAMED" ] || has_cmd named || has_cmd named-checkconf; then dns_app="yes"; fi
  if [ -n "$FILE_NAMED" ] && [ -f "$FILE_NAMED" ]; then
    dns_exists="yes"
    detect_dns_banner "$FILE_NAMED" && dns_set="yes"
  fi

  printf -v "${prefix}_MOTD_EXISTS" '%s' "$motd_exists"
  printf -v "${prefix}_MOTD_SET" '%s' "$motd_set"

  printf -v "${prefix}_ISSUE_EXISTS" '%s' "$issue_exists"
  printf -v "${prefix}_ISSUE_SET" '%s' "$issue_set"
  printf -v "${prefix}_ISSUE_INFO_LEAK" '%s' "$issue_leak"

  printf -v "${prefix}_VSFTPD_APPLICABLE" '%s' "$vs_app"
  printf -v "${prefix}_VSFTPD_EXISTS" '%s' "$vs_exists"
  printf -v "${prefix}_VSFTPD_SET" '%s' "$vs_set"

  printf -v "${prefix}_SENDMAIL_APPLICABLE" '%s' "$sm_app"
  printf -v "${prefix}_SENDMAIL_EXISTS" '%s' "$sm_exists"
  printf -v "${prefix}_SENDMAIL_SET" '%s' "$sm_set"

  printf -v "${prefix}_DNS_APPLICABLE" '%s' "$dns_app"
  printf -v "${prefix}_DNS_EXISTS" '%s' "$dns_exists"
  printf -v "${prefix}_DNS_SET" '%s' "$dns_set"
}

is_vulnerable_from_snapshot() {
  local p="$1"

  local motd_exists motd_set issue_exists issue_set issue_leak
  local vs_app vs_set sm_app sm_set dns_app dns_set

  motd_exists="$(eval "echo \${${p}_MOTD_EXISTS}")"
  motd_set="$(eval "echo \${${p}_MOTD_SET}")"

  issue_exists="$(eval "echo \${${p}_ISSUE_EXISTS}")"
  issue_set="$(eval "echo \${${p}_ISSUE_SET}")"
  issue_leak="$(eval "echo \${${p}_ISSUE_INFO_LEAK}")"

  vs_app="$(eval "echo \${${p}_VSFTPD_APPLICABLE}")"
  vs_set="$(eval "echo \${${p}_VSFTPD_SET}")"

  sm_app="$(eval "echo \${${p}_SENDMAIL_APPLICABLE}")"
  sm_set="$(eval "echo \${${p}_SENDMAIL_SET}")"

  dns_app="$(eval "echo \${${p}_DNS_APPLICABLE}")"
  dns_set="$(eval "echo \${${p}_DNS_SET}")"

  if [ "$motd_exists" != "yes" ] || [ "$motd_set" != "yes" ]; then return 0; fi
  if [ "$issue_exists" != "yes" ] || [ "$issue_set" != "yes" ]; then return 0; fi
  if [ "$issue_leak" = "yes" ]; then return 0; fi

  if [ "$vs_app" = "yes" ] && [ "$vs_set" != "yes" ]; then return 0; fi
  if [ "$sm_app" = "yes" ] && [ "$sm_set" != "yes" ]; then return 0; fi
  if [ "$dns_app" = "yes" ] && [ "$dns_set" != "yes" ]; then return 0; fi

  return 1
}

print_detect_result() {
  log "====================== Detect Result ======================"
  if [ "$DETECT_STATUS" = "PASS" ]; then log_ok "Detect Status: PASS"; else log_detected "Detect Status: FAIL"; fi

  [ "$DETECT_MOTD_EXISTS" = "yes" ] && log_ok "motd exists: YES ($FILE_MOTD)" || log_detected "motd exists: NO ($FILE_MOTD)"
  [ "$DETECT_MOTD_SET" = "yes" ] && log_ok "motd warning set: YES" || log_detected "motd warning set: NO"

  [ "$DETECT_ISSUE_EXISTS" = "yes" ] && log_ok "issue.net exists: YES ($FILE_ISSUE_NET)" || log_detected "issue.net exists: NO ($FILE_ISSUE_NET)"
  [ "$DETECT_ISSUE_SET" = "yes" ] && log_ok "issue.net warning set: YES" || log_detected "issue.net warning set: NO"
  [ "$DETECT_ISSUE_INFO_LEAK" = "yes" ] && log_detected "issue.net OS/version info leak: YES (\\s/\\r/\\v/\\m)" || log_ok "issue.net OS/version info leak: NO"

  if [ "$DETECT_VSFTPD_APPLICABLE" = "yes" ]; then
    [ "$DETECT_VSFTPD_EXISTS" = "yes" ] && log_ok "FTP(vsftpd) config exists: YES ($FILE_VSFTPD)" || log_detected "FTP(vsftpd) config exists: NO"
    [ "$DETECT_VSFTPD_SET" = "yes" ] && log_ok "FTP banner set: YES" || log_detected "FTP banner set: NO"
  else
    log_ok "FTP(vsftpd): N/A"
  fi

  if [ "$DETECT_SENDMAIL_APPLICABLE" = "yes" ]; then
    [ "$DETECT_SENDMAIL_EXISTS" = "yes" ] && log_ok "SMTP(sendmail) config exists: YES ($FILE_SENDMAIL_CF)" || log_detected "SMTP(sendmail) config exists: NO"
    [ "$DETECT_SENDMAIL_SET" = "yes" ] && log_ok "SMTP banner set: YES" || log_detected "SMTP banner set: NO"
  else
    log_ok "SMTP(sendmail): N/A"
  fi

  if [ "$DETECT_DNS_APPLICABLE" = "yes" ]; then
    [ "$DETECT_DNS_EXISTS" = "yes" ] && log_ok "DNS(named/bind) config exists: YES ($FILE_NAMED)" || log_detected "DNS(named/bind) config exists: NO"
    [ "$DETECT_DNS_SET" = "yes" ] && log_ok "DNS warning set: YES" || log_detected "DNS warning set: NO"
  else
    log_ok "DNS(named/bind): N/A"
  fi

  log "==========================================================="
}

detect() {
  take_snapshot "DETECT"
  if is_vulnerable_from_snapshot "DETECT"; then DETECT_STATUS="FAIL"; else DETECT_STATUS="PASS"; fi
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
    *)       DO_REMEDIATE="no" ;;
  esac
  log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

  if [ "$DO_REMEDIATE" = "no" ]; then
    log_info "Remediation skipped by user request."
    return 1
  fi
  return 0
}

apply_banner_replace_file() {
  local f="$1"
  local tmp
  tmp="$(mktemp)"
  {
    echo "### ${MARKER}"
    echo "$BANNER_TEXT"
    echo
  } > "$tmp"
  cp -f "$tmp" "$f"
  rm -f "$tmp"
}

apply_motd_issue_fix() {
  # motd: 경고 없으면 배너로 교체
  if [ -f "$FILE_MOTD" ]; then
    if ! file_has_content "$FILE_MOTD"; then
      backup "$FILE_MOTD"
      apply_banner_replace_file "$FILE_MOTD"
      log_patched "Configured warning message: $FILE_MOTD"
    fi
  else
    backup "$FILE_MOTD"
    apply_banner_replace_file "$FILE_MOTD"
    log_patched "Created and configured warning message: $FILE_MOTD"
  fi

  # issue.net: 경고 없거나 \s/\r/\v/\m 노출이면 배너로 교체
  if [ -f "$FILE_ISSUE_NET" ]; then
    if ! file_has_content "$FILE_ISSUE_NET" || issue_has_info_leak "$FILE_ISSUE_NET"; then
      backup "$FILE_ISSUE_NET"
      apply_banner_replace_file "$FILE_ISSUE_NET"
      log_patched "Configured warning message and removed info leak patterns: $FILE_ISSUE_NET"
    fi
  else
    backup "$FILE_ISSUE_NET"
    apply_banner_replace_file "$FILE_ISSUE_NET"
    log_patched "Created and configured warning message: $FILE_ISSUE_NET"
  fi
}

apply_vsftpd_banner() {
  local conf="$1"
  [ -f "$conf" ] || return 1
  detect_vsftpd_banner "$conf" && return 0

  backup "$conf"
  local esc
  esc="$(printf '%s' "$BANNER_ONE_LINE" | sed 's/[\/&]/\\&/g')"

  if grep -qiE '^[[:space:]]*ftpd_banner[[:space:]]*=' "$conf"; then
    sed -i -r "s|^[[:space:]]*ftpd_banner[[:space:]]*=.*|ftpd_banner=\"${esc}\"|I" "$conf"
  else
    local tmp
    tmp="$(mktemp)"
    {
      echo "ftpd_banner=\"${BANNER_ONE_LINE}\""
      echo
      cat "$conf"
    } > "$tmp"
    cp -f "$tmp" "$conf"
    rm -f "$tmp"
  fi
  return 0
}

apply_sendmail_banner() {
  local f="$1"
  [ -f "$f" ] || return 1
  detect_sendmail_banner "$f" && return 0

  backup "$f"
  sed -i -r '/^[[:space:]]*O[[:space:]]*Smtp(GreetingMessage|[[:space:]]+GreetingMessage)[[:space:]]*=/Id' "$f"
  echo "O SmtpGreetingMessage=\"220 ${BANNER_ONE_LINE}\"" >> "$f"
  return 0
}

apply_dns_banner() {
  local f="$1"
  [ -f "$f" ] || return 1
  detect_dns_banner "$f" && return 0

  backup "$f"
  local tmp
  tmp="$(mktemp)"
  {
    echo "/* ${MARKER}"
    echo "$BANNER_TEXT"
    echo "*/"
    echo
    cat "$f"
  } > "$tmp"
  cp -f "$tmp" "$f"
  rm -f "$tmp"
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
  log "==========================================================="
}

remediate() {
  if [ "$DETECT_STATUS" = "PASS" ]; then
    DO_REMEDIATE="no"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    REMEDIATE_STATUS="PASS"
    take_snapshot "POST"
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

  apply_motd_issue_fix

  if [ "$DETECT_VSFTPD_APPLICABLE" = "yes" ] && [ -n "$FILE_VSFTPD" ] && [ -f "$FILE_VSFTPD" ]; then
    apply_vsftpd_banner "$FILE_VSFTPD" && log_patched "Applied FTP banner to $FILE_VSFTPD" || true
  fi

  if [ "$DETECT_SENDMAIL_APPLICABLE" = "yes" ] && [ -f "$FILE_SENDMAIL_CF" ]; then
    apply_sendmail_banner "$FILE_SENDMAIL_CF" && log_patched "Applied SMTP banner to $FILE_SENDMAIL_CF" || true
  fi

  if [ "$DETECT_DNS_APPLICABLE" = "yes" ] && [ -n "$FILE_NAMED" ] && [ -f "$FILE_NAMED" ]; then
    apply_dns_banner "$FILE_NAMED" && log_patched "Applied DNS warning comment to $FILE_NAMED" || true
  fi

  take_snapshot "POST"
  if is_vulnerable_from_snapshot "POST"; then REMEDIATE_STATUS="FAIL"; else REMEDIATE_STATUS="PASS"; fi
}

# -------------------------------------------------------------------------
# 5) JSON 저장
# -------------------------------------------------------------------------
write_json() {
  local backed="[]"
  local b i

  if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
    backed="["
    for i in "${!BACKED_UP_FILES[@]}"; do
      b="$(json_escape_multiline "${BACKED_UP_FILES[$i]}")"
      [ "$i" -gt 0 ] && backed="${backed},"
      backed="${backed}\"${b}\""
    done
    backed="${backed}]"
  fi

  local det_smtp_set="$DETECT_SENDMAIL_SET"
  local det_dns_set="$DETECT_DNS_SET"
  [ "$DETECT_SENDMAIL_APPLICABLE" = "yes" ] || det_smtp_set="n/a"
  [ "$DETECT_DNS_APPLICABLE" = "yes" ] || det_dns_set="n/a"

  local post_smtp_set="$POST_SENDMAIL_SET"
  local post_dns_set="$POST_DNS_SET"
  [ "$POST_SENDMAIL_APPLICABLE" = "yes" ] || post_smtp_set="n/a"
  [ "$POST_DNS_APPLICABLE" = "yes" ] || post_dns_set="n/a"

  local -a files=()
  [ -n "$FILE_MOTD" ] && files+=("$FILE_MOTD")
  [ -n "$FILE_ISSUE_NET" ] && files+=("$FILE_ISSUE_NET")
  [ -n "$FILE_VSFTPD" ] && files+=("$FILE_VSFTPD")
  [ -n "$FILE_SENDMAIL_CF" ] && files+=("$FILE_SENDMAIL_CF")
  [ -n "$FILE_NAMED" ] && files+=("$FILE_NAMED")

  local files_checked_json="[]"
  if [ "${#files[@]}" -gt 0 ]; then
    files_checked_json="["
    for i in "${!files[@]}"; do
      b="$(json_escape_multiline "${files[$i]}")"
      [ "$i" -gt 0 ] && files_checked_json+=","
      files_checked_json+="\"${b}\""
    done
    files_checked_json+="]"
  fi

  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["SI-4"],
  "check_target": "Logon warning message (U-68)",
  "discussion": "Good: logon warning message is configured for server and applicable services, and issue.net does not expose OS/version info.\\nVulnerable: warning message is missing or issue.net exposes OS/version info.",
  "check_content": "Check /etc/motd and /etc/issue.net for warning keywords/marker. Also check /etc/issue.net for OS/version exposure patterns (\\\\s, \\\\r, \\\\v, \\\\m). If FTP/SMTP/DNS are applicable, check their banner/warning settings.",
  "fix_text": "Configure a clear warning message about authorized use and monitoring at logon. Remove OS/version exposure patterns from /etc/issue.net. Apply to /etc/motd, /etc/issue.net and service banners as needed.",
  "payload": {
    "severity": "low",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": ["Information disclosure via login banner", "OS/version fingerprinting"],
    "TTP": ["T1592.002"],
    "files_checked": $files_checked_json
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "motd_exists": "$DETECT_MOTD_EXISTS",
      "motd_warning_set": "$DETECT_MOTD_SET",
      "issue_net_exists": "$DETECT_ISSUE_EXISTS",
      "issue_net_warning_set": "$DETECT_ISSUE_SET",
      "issue_net_osinfo_exposed": "$DETECT_ISSUE_INFO_LEAK",
      "ftp_applicable": "$DETECT_VSFTPD_APPLICABLE",
      "ftp_banner_set": "$DETECT_VSFTPD_SET",
      "smtp_applicable": "$DETECT_SENDMAIL_APPLICABLE",
      "smtp_banner_set": "$det_smtp_set",
      "dns_applicable": "$DETECT_DNS_APPLICABLE",
      "dns_warning_set": "$det_dns_set",
      "backup_files": []
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "motd_exists": "$POST_MOTD_EXISTS",
      "motd_warning_set": "$POST_MOTD_SET",
      "issue_net_exists": "$POST_ISSUE_EXISTS",
      "issue_net_warning_set": "$POST_ISSUE_SET",
      "issue_net_osinfo_exposed": "$POST_ISSUE_INFO_LEAK",
      "ftp_applicable": "$POST_VSFTPD_APPLICABLE",
      "ftp_banner_set": "$POST_VSFTPD_SET",
      "smtp_applicable": "$POST_SENDMAIL_APPLICABLE",
      "smtp_banner_set": "$post_smtp_set",
      "dns_applicable": "$POST_DNS_APPLICABLE",
      "dns_warning_set": "$post_dns_set",
      "backup_files": $backed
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
  log "             [U-68] Logon Warning Message Check"
  log "============================================================"
  log_info "$TS"
  log_info "assessment file: $ASSESSMENT_FILE"

  detect
  remediate

  if [ "$DETECT_STATUS" = "PASS" ]; then
    write_json
    log_info "Logon warning message is configured and issue.net does not expose OS/version info. No change required."
    return 0
  fi

  print_remediate_result
  write_json

  log_info "Log file: $LOG_FILE"
  log_info "Result JSON: $JSON_FILE"

  local backup_line="none"
  if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
    backup_line="$(printf '%s, ' "${BACKED_UP_FILES[@]}")"
    backup_line="${backup_line%, }"
  fi
  log_info "Backup files: $backup_line"
}

main
