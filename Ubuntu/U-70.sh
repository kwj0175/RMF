#!/bin/bash
# =========================================================================
# KISA Security Check Script - U-70
# Restrict expn, vrfy commands (Sendmail PrivacyOptions) (Detect + Remediate)
# - Detect: SMTP(sendmail) 사용 여부 확인 + PrivacyOptions(noexpn/novrfy/goaway) 설정 점검
# - Remediate: SMTP 사용 중이며 옵션 미설정 시 noexpn, novrfy 추가(또는 goaway 존재 확인) + 서비스 재시작 시도
# =========================================================================

# -------------------------------------------------------------------------
# 0) 변수/경로 정의
# -------------------------------------------------------------------------
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="${DIR}/logs/U-70.log"
JSON_FILE="${DIR}/results/U-70.json"
BACKUP_DIR="${DIR}/backup/U-70"

AUTO_REMEDIATE="false"   # -r/-y 옵션이면 true
NO_REMEDIATE="false"     # -n 옵션이면 true
DO_REMEDIATE="no"

# 점검 대상 파일
# - SOLARIS/LINUX/HP-UX: /etc/mail/sendmail.cf
# - AIX: /etc/sendmail.cf
ASSESSMENT_FILE="/etc/mail/sendmail.cf, /etc/sendmail.cf"
TARGET_FILE=""

# 점검/조치 상태
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

# Detect 스냅샷(탐지 단계 값 고정)
DETECT_APPLICABLE="yes"        # SMTP 미사용이면 "no"(N/A)
DETECT_SMTP_ACTIVE="no"

DETECT_CONF_EXISTS="no"
DETECT_PRIVACY_LINE=""
DETECT_OPTION_SET="no"
DETECT_OPTIONS_FOUND=""        # noexpn/novrfy/goaway 중 발견된 것

# Post 스냅샷(조치 이후 재탐지 값)
POST_APPLICABLE="yes"
POST_SMTP_ACTIVE="no"

POST_CONF_EXISTS="no"
POST_PRIVACY_LINE=""
POST_OPTION_SET="no"
POST_OPTIONS_FOUND=""

# 서비스 재시작 상태
RESTART_STATUS="n/a"

# 백업 파일 기록
BACKED_UP_FILES=()

# 필요한 옵션
REQ_OPTS_REGEX="(noexpn|novrfy|goaway)"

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
has_cmd() { command -v "$1" >/dev/null 2>&1; }

pick_target_file() {
  if [ -f "/etc/mail/sendmail.cf" ]; then
    echo "/etc/mail/sendmail.cf"
    return 0
  fi
  if [ -f "/etc/sendmail.cf" ]; then
    echo "/etc/sendmail.cf"
    return 0
  fi
  echo ""
  return 1
}

is_smtp_active() {
  # sendmail 프로세스 존재 또는 25/TCP LISTEN이면 활성으로 간주
  if ps -ef 2>/dev/null | grep -v '[g]rep' | grep -qi 'sendmail'; then
    return 0
  fi

  if has_cmd ss; then
    ss -ltn 2>/dev/null | grep -qE '(:25[[:space:]]|:25$)' && return 0
  elif has_cmd netstat; then
    netstat -ltn 2>/dev/null | grep -qE '(:25[[:space:]]|\.25[[:space:]])' && return 0
  fi

  return 1
}

get_privacy_line() {
  local f="$1"
  [ -r "$f" ] || { echo ""; return 1; }

  # 마지막 유효 라인을 우선 사용
  grep -Ei '^[[:space:]]*O[[:space:]]+PrivacyOptions[[:space:]]*=' "$f" 2>/dev/null | tail -n 1 || true
}

options_found_from_line() {
  local line="$1"
  local found=""
  echo "$line" | grep -qiE 'noexpn' && found="${found}noexpn,"
  echo "$line" | grep -qiE 'novrfy' && found="${found}novrfy,"
  echo "$line" | grep -qiE 'goaway' && found="${found}goaway,"
  found="${found%,}"
  printf '%s' "$found"
}

take_snapshot() {
  local prefix="$1"

  local applicable="yes" smtp_active="no"
  local conf_exists="no" privacy_line="" option_set="no" found=""

  TARGET_FILE="$(pick_target_file || true)"

  if is_smtp_active; then
    smtp_active="yes"
    applicable="yes"
  else
    smtp_active="no"
    applicable="no"
  fi

  if [ -n "$TARGET_FILE" ] && [ -f "$TARGET_FILE" ]; then
    conf_exists="yes"
    privacy_line="$(get_privacy_line "$TARGET_FILE")"
    if [ -n "$privacy_line" ] && echo "$privacy_line" | grep -qiE "$REQ_OPTS_REGEX"; then
      option_set="yes"
      found="$(options_found_from_line "$privacy_line")"
    else
      option_set="no"
      found="$(options_found_from_line "$privacy_line")"
    fi
  else
    conf_exists="no"
    privacy_line=""
    option_set="no"
    found=""
  fi

  # SMTP 미사용이면 N/A 처리
  if [ "$applicable" = "no" ]; then
    option_set="n/a"
    found="n/a"
    if [ "$conf_exists" != "yes" ]; then
      privacy_line="n/a"
    fi
  fi

  printf -v "${prefix}_APPLICABLE" '%s' "$applicable"
  printf -v "${prefix}_SMTP_ACTIVE" '%s' "$smtp_active"
  printf -v "${prefix}_CONF_EXISTS" '%s' "$conf_exists"
  printf -v "${prefix}_PRIVACY_LINE" '%s' "$privacy_line"
  printf -v "${prefix}_OPTION_SET" '%s' "$option_set"
  printf -v "${prefix}_OPTIONS_FOUND" '%s' "$found"
}

# 취약 판정:
# - SMTP 미사용(N/A)이면 PASS
# - SMTP 사용 중이고, PrivacyOptions에 (noexpn|novrfy|goaway) 중 하나라도 없으면 FAIL
# - SMTP 사용 중인데 설정파일이 없거나 읽기 불가/라인 없음이면 보수적으로 FAIL
is_vulnerable_from_snapshot() {
  local p="$1"
  local applicable smtp_active conf_exists option_set

  applicable="$(eval "echo \${${p}_APPLICABLE}")"
  smtp_active="$(eval "echo \${${p}_SMTP_ACTIVE}")"
  conf_exists="$(eval "echo \${${p}_CONF_EXISTS}")"
  option_set="$(eval "echo \${${p}_OPTION_SET}")"

  if [ "$applicable" = "no" ] || [ "$smtp_active" = "no" ]; then
    return 1
  fi

  if [ "$conf_exists" != "yes" ]; then
    return 0
  fi

  if [ "$option_set" = "yes" ]; then
    return 1
  fi
  return 0
}

print_detect_result() {
  log "====================== Detect Result ======================="
  if [ "$DETECT_STATUS" = "PASS" ]; then log_ok "Detect Status: PASS"; else log_detected "Detect Status: FAIL"; fi

  if [ "$DETECT_APPLICABLE" = "no" ]; then
    log_ok "SMTP(sendmail) active: NO (N/A)"
    log_ok "PrivacyOptions option set: N/A"
  else
    [ "$DETECT_SMTP_ACTIVE" = "yes" ] && log_ok "SMTP(sendmail) active: YES" || log_detected "SMTP(sendmail) active: NO (unexpected)"
    if [ -n "$TARGET_FILE" ] && [ -f "$TARGET_FILE" ]; then
      log_ok "Config file exists: YES ($TARGET_FILE)"
    else
      log_detected "Config file exists: NO (sendmail.cf not found)"
    fi

    if [ "$DETECT_OPTION_SET" = "yes" ]; then
      log_ok "PrivacyOptions has ($REQ_OPTS_REGEX): YES ($DETECT_OPTIONS_FOUND)"
    else
      log_detected "PrivacyOptions has ($REQ_OPTS_REGEX): NO ($DETECT_OPTIONS_FOUND)"
    fi
  fi
  log "============================================================"
}

detect() {
  take_snapshot "DETECT"

  DETECT_APPLICABLE="$DETECT_APPLICABLE"
  DETECT_SMTP_ACTIVE="$DETECT_SMTP_ACTIVE"
  DETECT_CONF_EXISTS="$DETECT_CONF_EXISTS"
  DETECT_PRIVACY_LINE="$DETECT_PRIVACY_LINE"
  DETECT_OPTION_SET="$DETECT_OPTION_SET"
  DETECT_OPTIONS_FOUND="$DETECT_OPTIONS_FOUND"

  if is_vulnerable_from_snapshot "DETECT"; then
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

patch_privacyoptions() {
  local f="$1"
  [ -f "$f" ] || return 1

  local line
  line="$(get_privacy_line "$f")"
  if [ -n "$line" ] && echo "$line" | grep -qiE "$REQ_OPTS_REGEX"; then
    return 0
  fi

  backup "$f"

  awk '
    BEGIN { IGNORECASE=1; patched=0; found=0; }
    function has_token(s, t) {
      return (tolower(s) ~ ("(^|,)" tolower(t) "($|,)"));
    }
    function trim(s) {
      sub(/^[[:space:]]+/, "", s);
      sub(/[[:space:]]+$/, "", s);
      return s;
    }
    {
      line=$0
      if (tolower(line) ~ /^[[:space:]]*o[[:space:]]+privacyoptions[[:space:]]*=/) {
        found=1
        split(line, parts, "=")
        left=parts[1]
        right=""
        for (i=2; i<=length(parts); i++) {
          if (i>2) right=right "="
          right=right parts[i]
        }
        right=trim(right)
        rlow=tolower(right)

        # goaway가 이미 있으면 그대로 둠
        if (index(rlow, "goaway") > 0) {
          print line
          next
        }

        # noexpn/novrfy 누락분만 추가
        if (index(rlow, "noexpn") == 0) right = right ",noexpn"
        rlow=tolower(right)
        if (index(rlow, "novrfy") == 0) right = right ",novrfy"

        print left "=" right
        patched=1
        next
      }
      print line
    }
    END {
      if (found==0) {
        print "O PrivacyOptions=authwarnings,noexpn,novrfy"
      }
    }
  ' "$f" > "${f}.tmp.u70" && cp -f "${f}.tmp.u70" "$f" && rm -f "${f}.tmp.u70"
}

restart_sendmail() {
  RESTART_STATUS="NOT_ATTEMPTED"

  # systemctl 우선
  if has_cmd systemctl; then
    if systemctl list-unit-files --type=service --no-pager 2>/dev/null | awk '{print $1}' | grep -qx "sendmail.service"; then
      systemctl restart sendmail 2>/dev/null && { RESTART_STATUS="SUCCESS"; return 0; }
      RESTART_STATUS="FAILED"; return 1
    fi
    if systemctl list-unit-files --type=service --no-pager 2>/dev/null | awk '{print $1}' | grep -qx "sendmail-mta.service"; then
      systemctl restart sendmail-mta 2>/dev/null && { RESTART_STATUS="SUCCESS"; return 0; }
      RESTART_STATUS="FAILED"; return 1
    fi
  fi

  # service/init.d 폴백
  if has_cmd service; then
    service sendmail restart 2>/dev/null && { RESTART_STATUS="SUCCESS"; return 0; }
  fi
  if [ -x "/etc/init.d/sendmail" ]; then
    /etc/init.d/sendmail restart 2>/dev/null && { RESTART_STATUS="SUCCESS"; return 0; }
  fi

  RESTART_STATUS="FAILED"
  return 1
}

print_remediate_result() {
  log "==================== Remediate Result ======================"
  case "$REMEDIATE_STATUS" in
    PASS)    log_ok "Remediate Status: PASS" ;;
    FAIL)    log_detected "Remediate Status: FAIL" ;;
    SKIPPED) log_info "Remediate Status: SKIPPED" ;;
    *)       log_info "Remediate Status: $REMEDIATE_STATUS" ;;
  esac

  if [ "$POST_APPLICABLE" = "no" ]; then
    log_ok "SMTP(sendmail) active: NO (N/A)"
    log_ok "PrivacyOptions option set: N/A"
  else
    if [ -n "$TARGET_FILE" ] && [ -f "$TARGET_FILE" ]; then
      log_ok "Config file exists: YES ($TARGET_FILE)"
    else
      log_detected "Config file exists: NO (sendmail.cf not found)"
    fi

    if [ "$POST_OPTION_SET" = "yes" ]; then
      log_ok "PrivacyOptions has ($REQ_OPTS_REGEX): YES ($POST_OPTIONS_FOUND)"
    else
      log_detected "PrivacyOptions has ($REQ_OPTS_REGEX): NO ($POST_OPTIONS_FOUND)"
    fi

    if [ "$RESTART_STATUS" != "n/a" ]; then
      log_info "Restart status: $RESTART_STATUS"
    fi
  fi

  log "============================================================"
}

remediate() {
  if [ "$DETECT_STATUS" = "PASS" ]; then
    DO_REMEDIATE="no"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    REMEDIATE_STATUS="PASS"
    RESTART_STATUS="n/a"

    take_snapshot "POST"
    POST_APPLICABLE="$POST_APPLICABLE"
    POST_SMTP_ACTIVE="$POST_SMTP_ACTIVE"
    POST_CONF_EXISTS="$POST_CONF_EXISTS"
    POST_PRIVACY_LINE="$POST_PRIVACY_LINE"
    POST_OPTION_SET="$POST_OPTION_SET"
    POST_OPTIONS_FOUND="$POST_OPTIONS_FOUND"
    return 0
  fi

  if [ "$AUTO_REMEDIATE" = "true" ]; then
    DO_REMEDIATE="yes"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    log_info "Auto-remediation enabled (-r)."
  else
    if ! prompt_remediation; then
      REMEDIATE_STATUS="SKIPPED"
      RESTART_STATUS="NOT_ATTEMPTED"
      take_snapshot "POST"
      POST_APPLICABLE="$POST_APPLICABLE"
      POST_SMTP_ACTIVE="$POST_SMTP_ACTIVE"
      POST_CONF_EXISTS="$POST_CONF_EXISTS"
      POST_PRIVACY_LINE="$POST_PRIVACY_LINE"
      POST_OPTION_SET="$POST_OPTION_SET"
      POST_OPTIONS_FOUND="$POST_OPTIONS_FOUND"
      return 0
    fi
  fi

  # SMTP가 active인데 파일이 없으면 보수적으로 FAIL
  if [ -z "$TARGET_FILE" ] || [ ! -f "$TARGET_FILE" ]; then
    log_error "sendmail.cf not found. Manual remediation required."
    REMEDIATE_STATUS="FAIL"
    RESTART_STATUS="NOT_ATTEMPTED"
    take_snapshot "POST"
    POST_APPLICABLE="$POST_APPLICABLE"
    POST_SMTP_ACTIVE="$POST_SMTP_ACTIVE"
    POST_CONF_EXISTS="$POST_CONF_EXISTS"
    POST_PRIVACY_LINE="$POST_PRIVACY_LINE"
    POST_OPTION_SET="$POST_OPTION_SET"
    POST_OPTIONS_FOUND="$POST_OPTIONS_FOUND"
    return 1
  fi

  if patch_privacyoptions "$TARGET_FILE"; then
    log_patched "Updated PrivacyOptions in $TARGET_FILE (add noexpn/novrfy or keep goaway)."
  else
    log_error "Failed to patch $TARGET_FILE. Manual fix required."
    REMEDIATE_STATUS="FAIL"
    RESTART_STATUS="NOT_ATTEMPTED"
    take_snapshot "POST"
    POST_APPLICABLE="$POST_APPLICABLE"
    POST_SMTP_ACTIVE="$POST_SMTP_ACTIVE"
    POST_CONF_EXISTS="$POST_CONF_EXISTS"
    POST_PRIVACY_LINE="$POST_PRIVACY_LINE"
    POST_OPTION_SET="$POST_OPTION_SET"
    POST_OPTIONS_FOUND="$POST_OPTIONS_FOUND"
    return 1
  fi

  # 재시작 시도
  restart_sendmail || true

  take_snapshot "POST"
  POST_APPLICABLE="$POST_APPLICABLE"
  POST_SMTP_ACTIVE="$POST_SMTP_ACTIVE"
  POST_CONF_EXISTS="$POST_CONF_EXISTS"
  POST_PRIVACY_LINE="$POST_PRIVACY_LINE"
  POST_OPTION_SET="$POST_OPTION_SET"
  POST_OPTIONS_FOUND="$POST_OPTIONS_FOUND"

  if is_vulnerable_from_snapshot "POST"; then
    REMEDIATE_STATUS="FAIL"
  else
    REMEDIATE_STATUS="PASS"
  fi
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

  local det_line post_line
  det_line="$(json_escape_multiline "$DETECT_PRIVACY_LINE")"
  post_line="$(json_escape_multiline "$POST_PRIVACY_LINE")"

  local file_path
  file_path="$TARGET_FILE"
  [ -z "$file_path" ] && file_path="n/a"

  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["SI-2", "SI-5"],
  "check_target": "Restrict expn, vrfy commands (U-70)",
  "discussion": "Good: SMTP service is not used (N/A) or PrivacyOptions includes noexpn/novrfy/goaway.\\nVulnerable: SMTP service is used and PrivacyOptions does NOT include noexpn/novrfy/goaway.",
  "check_content": "If SMTP(sendmail) is active, check 'O PrivacyOptions=...' in sendmail.cf for noexpn, novrfy, or goaway.",
  "fix_text": "Add noexpn, novrfy (or goaway) to PrivacyOptions in sendmail.cf and restart the SMTP service.",
  "payload": {
    "severity": "medium",
    "port": [25],
    "service": ["sendmail", "smtp"],
    "protocol": ["TCP"],
    "threat": ["Information leakage via VRFY/EXPN", "User enumeration", "Social engineering"],
    "TTP": ["T1592", "T1595.002"],
    "required_options": ["noexpn", "novrfy", "goaway"],
    "files_checked": ["/etc/mail/sendmail.cf", "/etc/sendmail.cf"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "applicable": "$DETECT_APPLICABLE",
      "smtp_active": "$DETECT_SMTP_ACTIVE",
      "file_path": "$file_path",
      "conf_exists": "$DETECT_CONF_EXISTS",
      "privacyoptions_line_before": "$det_line",
      "privacyoptions_line_after": "$det_line",
      "option_set": "$DETECT_OPTION_SET",
      "options_found": "$DETECT_OPTIONS_FOUND",
      "restart_status": "n/a",
      "backup_files": []
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "applicable": "$POST_APPLICABLE",
      "smtp_active": "$POST_SMTP_ACTIVE",
      "file_path": "$file_path",
      "conf_exists": "$POST_CONF_EXISTS",
      "privacyoptions_line_before": "$det_line",
      "privacyoptions_line_after": "$post_line",
      "option_set": "$POST_OPTION_SET",
      "options_found": "$POST_OPTIONS_FOUND",
      "restart_status": "$RESTART_STATUS",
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
  log "             [U-70] Restrict EXPN/VRFY Commands"
  log "============================================================"
  log_info "$TS"
  log_info "assessment file: $ASSESSMENT_FILE"

  detect

  if [ "$DETECT_STATUS" = "PASS" ]; then
    remediate
    write_json

    if [ "$DETECT_APPLICABLE" = "no" ]; then
      log_info "SMTP service not active. N/A. No change required."
    else
      log_info "PrivacyOptions already set (noexpn/novrfy/goaway). No change required."
    fi
    return 0
  fi

  remediate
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

