#!/bin/bash
# =========================================================================
# KISA Security Check Script - U-67
# SNMP Community String Complexity Check (Detect + Remediate)
# - Detect: snmpd.conf 내 Community 지시어(rocommunity/rwcommunity/com2sec 등)에서
#           public/private 사용 여부 점검
# - Remediate: public/private -> 사용자 입력(또는 -r/-c) 값으로 치환 (라인번호 기반 안전 수정)
#   * 주의: Community String은 민감정보이므로 로그/JSON에는 마스킹 저장
# =========================================================================

# -------------------------------------------------------------------------
# 0) 변수/경로 정의
# -------------------------------------------------------------------------
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="${DIR}/logs/U-67.log"
JSON_FILE="${DIR}/results/U-67.json"
BACKUP_DIR="${DIR}/backup/U-67"

AUTO_REMEDIATE="false"      # -r 옵션이면 true
NO_REMEDIATE="false"     # -n 옵션이면 true
DO_REMEDIATE="no"
NEW_COMMUNITY=""            # -c 로 받거나, 프롬프트로 입력받거나, -r에서 자동생성

# 테스트/운영 안전을 위해 환경변수로 점검대상 파일 오버라이드 가능
# 예) sudo SNMP_CONF_OVERRIDE=/tmp/u67_snmpd.conf bash U-67.sh
SNMP_CONF="${SNMP_CONF_OVERRIDE:-/etc/snmp/snmpd.conf}"
ASSESSMENT_FILE="$SNMP_CONF"

# 점검/조치 상태
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
DETECT_APPLICABLE="yes"     # 파일 없으면 "no"(N/A)

# Detect 스냅샷
DETECT_CONF_EXISTS="no"
DETECT_VULN_FOUND="no"
DETECT_VULN_COUNT="0"
DETECT_VULN_LINES=""        # "lineNo<TAB>line" 멀티라인
DETECT_VULN_LINE_NUMS=()    # 라인번호 배열

# Post 스냅샷
POST_CONF_EXISTS="no"
POST_VULN_FOUND="no"
POST_VULN_COUNT="0"
POST_VULN_LINES=""
POST_VULN_LINE_NUMS=()

# 백업 파일 기록
BACKED_UP_FILES=()

# 지시어/취약 커뮤니티 패턴
COMMUNITY_DIRECTIVES_REGEX='(rocommunity6?|rwcommunity6?|com2sec)'
VULNERABLE_COMMUNITIES_REGEX='(public|private)'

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

mask_secret() {
  local s="$1"
  local n="${#s}"
  if [ "$n" -le 4 ]; then
    echo "****"
  else
    echo "${s:0:2}***${s: -2} (len=$n)"
  fi
}

# 화면엔 전체값 출력(사용자 확인용), 로그/JSON엔 마스킹만 남김
print_secret_once() {
  local s="$1"
  echo -e "\033[32m\033[1m[SECRET] NEW Community String: ${s}\033[0m"
  log_file "[SECRET] NEW Community String: $(mask_secret "$s")"
}

# -------------------------------------------------------------------------
# 2) 매개변수 처리
# -------------------------------------------------------------------------
while getopts "rc:ynh" opt; do
  case "$opt" in
    r|y) AUTO_REMEDIATE="true" ;;
    n) NO_REMEDIATE="true" ;;
    c) NEW_COMMUNITY="$OPTARG" ;;
    h)
      echo "Usage: sudo bash $0 [-r] [-c <new_community>]"
      echo "  -r   Auto-remediation (no prompt)"
      echo "  -c   New community string (recommended with -r)"
      echo "Env:"
      echo "  SNMP_CONF_OVERRIDE=/path/to/snmpd.conf  (for safe testing)"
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
take_snapshot() {
  local prefix="$1"

  local conf_exists="no"
  local vuln_found="no"
  local vuln_count="0"
  local vuln_lines=""
  local -a vuln_nums=()

  if [ -f "$SNMP_CONF" ]; then
    conf_exists="yes"
    shopt -s nocasematch

    # 라인번호 기반으로 취약 라인 수집
    while IFS=$'\t' read -r ln raw; do
      # ln은 공백 패딩 포함 → 숫자만 남김
      ln="${ln//[[:space:]]/}"

      # 선행 공백 제거한 버전
      local trimmed="${raw#"${raw%%[![:space:]]*}"}"
      # 주석 라인 스킵
      [[ "$trimmed" =~ ^# ]] && continue

      # 인라인 주석 제거(뒤쪽 #...)
      local no_comment="${raw%%#*}"
      # 공백만 남으면 스킵
      [[ -z "${no_comment//[[:space:]]/}" ]] && continue

      # 지시어 포함 + public/private 토큰 존재 여부(토큰 경계 고려)
      # 경계: (^|비식별자) public/private (비식별자|$)
      if [[ "$no_comment" =~ ^[[:space:]]*$COMMUNITY_DIRECTIVES_REGEX[[:space:]]+ ]] && \
         [[ "$no_comment" =~ (^|[^[:alnum:]_])$VULNERABLE_COMMUNITIES_REGEX([^[:alnum:]_]|$) ]]; then
        vuln_found="yes"
        vuln_nums+=("$ln")
        vuln_lines+="${ln}\t${raw}"$'\n'
      fi
    done < <(nl -ba "$SNMP_CONF")

    shopt -u nocasematch

    vuln_count="${#vuln_nums[@]}"
  fi

  printf -v "${prefix}_CONF_EXISTS" '%s' "$conf_exists"
  printf -v "${prefix}_VULN_FOUND" '%s' "$vuln_found"
  printf -v "${prefix}_VULN_COUNT" '%s' "$vuln_count"
  printf -v "${prefix}_VULN_LINES" '%s' "$vuln_lines"

  if [ "$prefix" = "DETECT" ]; then
    DETECT_VULN_LINE_NUMS=("${vuln_nums[@]}")
  else
    POST_VULN_LINE_NUMS=("${vuln_nums[@]}")
  fi
}

is_vulnerable_from_snapshot() {
  local p="$1"
  local conf_exists vuln_found

  conf_exists="$(eval "echo \${${p}_CONF_EXISTS}")"
  vuln_found="$(eval "echo \${${p}_VULN_FOUND}")"

  # 파일 없으면 N/A로 PASS 처리
  if [ "$conf_exists" != "yes" ]; then
    return 1
  fi

  if [ "$vuln_found" = "yes" ]; then
    return 0
  fi
  return 1
}

print_detect_result() {
  log "====================== Detect Result ======================"
  if [ "$DETECT_STATUS" = "PASS" ]; then
    log_ok "Detect Status: PASS"
  else
    log_detected "Detect Status: FAIL"
  fi

  if [ "$DETECT_CONF_EXISTS" = "yes" ]; then
    log_ok "snmpd.conf exists: YES ($SNMP_CONF)"
  else
    log_ok "snmpd.conf exists: NO (N/A)"
  fi

  if [ "$DETECT_CONF_EXISTS" = "yes" ]; then
    if [ "$DETECT_VULN_FOUND" = "yes" ]; then
      log_detected "Vulnerable community (public/private) found: YES (count=$DETECT_VULN_COUNT)"
      log_detected "Vulnerable lines (lineNo<TAB>content):"
      # 멀티라인 그대로 출력
      log "$DETECT_VULN_LINES"
    else
      log_ok "Vulnerable community (public/private) found: NO"
    fi
  fi

  log "==========================================================="
}

detect() {
  take_snapshot "DETECT"

  if [ "$DETECT_CONF_EXISTS" != "yes" ]; then
    DETECT_APPLICABLE="no"
    DETECT_STATUS="PASS"
    print_detect_result
    return 0
  fi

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

generate_random_community() {
  # 24자 영숫자
  tr -dc 'A-Za-z0-9' </dev/urandom 2>/dev/null | head -c 24
}

validate_new_community() {
  local s="$1"
  # 빈 값 금지
  [ -n "$s" ] || return 1
  # public/private 금지(대소문자 무시)
  shopt -s nocasematch
  if [[ "$s" = "public" || "$s" = "private" ]]; then
    shopt -u nocasematch
    return 1
  fi
  shopt -u nocasematch
  return 0
}

get_new_community_interactive() {
  local s
  while true; do
    read -rp "Enter NEW secure Community String (avoid public/private): " s
    if validate_new_community "$s"; then
      NEW_COMMUNITY="$s"
      return 0
    fi
    log_error "Invalid community string. It must be non-empty and not 'public'/'private'."
  done
}

patch_snmp_conf_by_line_numbers() {
  local f="$SNMP_CONF"
  local esc
  esc="$(printf '%s' "$NEW_COMMUNITY" | sed 's/[\/&]/\\&/g')"

  # 라인번호 배열 기준으로 해당 라인에서 public/private 토큰만 치환
  local ln
  for ln in "${DETECT_VULN_LINE_NUMS[@]}"; do
    # GNU sed 기준: \< \> 를 단어 경계로 사용, I로 대소문자 무시
    sed -i -r "${ln}s/\<(public|private)\>/${esc}/Ig" "$f"
  done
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

  if [ "$POST_CONF_EXISTS" = "yes" ]; then
    if [ "$POST_VULN_FOUND" = "yes" ]; then
      log_detected "Vulnerable community (public/private) still found: YES (count=$POST_VULN_COUNT)"
      log_detected "Remaining vulnerable lines:"
      log "$POST_VULN_LINES"
    else
      log_ok "Vulnerable community (public/private) found: NO"
    fi
  else
    log_ok "snmpd.conf exists: NO (N/A)"
  fi
  log "==========================================================="
}

remediate() {
  # N/A 또는 PASS
  if [ "$DETECT_STATUS" = "PASS" ]; then
    DO_REMEDIATE="no"
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
    REMEDIATE_STATUS="PASS"

    POST_CONF_EXISTS="$DETECT_CONF_EXISTS"
    POST_VULN_FOUND="$DETECT_VULN_FOUND"
    POST_VULN_COUNT="$DETECT_VULN_COUNT"
    POST_VULN_LINES="$DETECT_VULN_LINES"
    POST_VULN_LINE_NUMS=("${DETECT_VULN_LINE_NUMS[@]}")
    return 0
  fi

  # DETECT_STATUS=FAIL (취약)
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

  # NEW_COMMUNITY 확보
  if ! validate_new_community "$NEW_COMMUNITY"; then
    if [ "$AUTO_REMEDIATE" = "true" ]; then
      NEW_COMMUNITY="$(generate_random_community)"
      # 화면에는 전체 출력, 로그에는 마스킹만
      print_secret_once "$NEW_COMMUNITY"
      log_info "NOTE: Save the community string safely. It is NOT stored in full in log/JSON."
    else
      get_new_community_interactive
      print_secret_once "$NEW_COMMUNITY"
      log_info "NOTE: Save the community string safely. It is NOT stored in full in log/JSON."
    fi
  else
    # -c로 받았으면 화면에 한번만 보여주고(사용자 확인), 로그엔 마스킹만
    print_secret_once "$NEW_COMMUNITY"
    log_info "NOTE: Save the community string safely. It is NOT stored in full in log/JSON."
  fi

  # 백업
  backup "$SNMP_CONF"

  # 패치
  if patch_snmp_conf_by_line_numbers; then
    log_patched "Replaced 'public/private' tokens in $SNMP_CONF (line-number based)"
  else
    log_error "Failed to patch $SNMP_CONF"
  fi

  # 재탐지
  take_snapshot "POST"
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
  local det_lines_escaped post_lines_escaped backed="[]"
  local i b
  local new_masked="n/a"

  det_lines_escaped="$(json_escape_multiline "$DETECT_VULN_LINES")"
  post_lines_escaped="$(json_escape_multiline "$POST_VULN_LINES")"

  if [ -n "$NEW_COMMUNITY" ]; then
    new_masked="$(mask_secret "$NEW_COMMUNITY")"
  fi

  if [ "${#BACKED_UP_FILES[@]}" -gt 0 ]; then
    backed="["
    for i in "${!BACKED_UP_FILES[@]}"; do
      b="$(json_escape_multiline "${BACKED_UP_FILES[$i]}")"
      if [ "$i" -gt 0 ]; then backed="${backed},"; fi
      backed="${backed}\"${b}\""
    done
    backed="${backed}]"
  fi

  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-6"],
  "check_target": "SNMP Community String complexity (U-67)",
  "discussion": "Good: SNMP community string is not 'public'/'private' (or SNMP config not present: N/A).\\nVulnerable: community string uses 'public' or 'private'.",
  "check_content": "Check $SNMP_CONF for rocommunity/rwcommunity/com2sec directives containing 'public' or 'private' (case-insensitive).",
  "fix_text": "Replace default community strings ('public'/'private') with a hard-to-guess value and ensure clients use the same value. Restart SNMP service if in use.",
  "payload": {
    "severity": "medium",
    "port": [161, 162],
    "service": ["snmp", "snmpd"],
    "protocol": ["UDP"],
    "threat": ["Information disclosure", "Unauthorized monitoring", "Device enumeration"],
    "TTP": ["T1046", "T1082"],
    "files_checked": ["$SNMP_CONF"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "applicable": "$DETECT_APPLICABLE",
      "conf_exists": "$DETECT_CONF_EXISTS",
      "vulnerable_found": "$DETECT_VULN_FOUND",
      "vulnerable_count": "$DETECT_VULN_COUNT",
      "vulnerable_lines": "$det_lines_escaped"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "conf_exists": "$POST_CONF_EXISTS",
      "vulnerable_found": "$POST_VULN_FOUND",
      "vulnerable_count": "$POST_VULN_COUNT",
      "vulnerable_lines": "$post_lines_escaped",
      "new_community_masked": "$new_masked",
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
  log "     [U-67] SNMP Community String Complexity Check"
  log "============================================================"
  log_info "$TS"
  log_info "assessment file: $ASSESSMENT_FILE"

  detect

  if [ "$DETECT_STATUS" = "PASS" ]; then
    remediate
    write_json
    if [ "$DETECT_APPLICABLE" = "no" ]; then
      log_info "SNMP config file not found. N/A. No change required."
    else
      log_info "No default community ('public/private') found. No change required."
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

