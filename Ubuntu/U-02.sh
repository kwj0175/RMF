#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         # 점검 실행 날짜(KST) EX: 2025-08-29T00:00:00+0900
DIR="$(cd "$(dirname "$0")" && pwd)"        # 점검 스크립트가 위치한 경로

LOG_FILE="$DIR/logs/U-02.log"            # 로그 파일 저장 경로 및 파일명
JSON_FILE="$DIR/results/U-02.json"           # 결과 파일 저장 경로 및 파일명(json형식)
BACKUP_DIR="$DIR/backup/U-02"

## 점검 할 파일명
FILE_PWQUALITY="/etc/security/pwquality.conf"

## 요구되는 패스워드 정책 (최소)
REQUIRED_MINLEN=8           # 최소 길이
REQUIRED_LCREDIT=-1         # 최소 소문자 개수 (음수: 최소 1개)
REQUIRED_UCREDIT=-1         # 최소 대문자 개수
REQUIRED_DCREDIT=-1         # 최소 숫자 개수
REQUIRED_OCREDIT=-1         # 최소 특수 문자 개수

## 추가되는 패스워드 정책
REQUIRED_MINCLASS=3         # 사용자 비밀번호에 포함되어야 하는 서로 다른 문자 클래스의 최소 개수
REQUIRED_MAXREPEAT=2        # 연속으로 같은 문자를 허용하는 최대 횟수
REQUIRED_MAXCLASSREPEAT=3   # 같은 문자 클래스가 연속으로 나올 수 있는 최대 수
REQUIRED_DICTCHECK=1        # 사전에 나오는 단어인지 검사
REQUIRED_USERCHECK=1        # 사용자 이름이 비밀번호에 포함되어 있는지 검사
REQUIRED_ENFORCING=1        # 검사를 강제할지 여부
REQUIRED_RETRY=3            # 사용자가 비밀번호 입력 시 재시도 허용 횟수 

DO_REMEDIATE="ask"

# 결과 상태
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

# 최초 탐지값 저장
BF_SAVED="no"
BF_DETECT_STATUS="FAIL"

BF_FOUND_MINLEN=""
BF_FOUND_LCREDIT=""
BF_FOUND_UCREDIT=""
BF_FOUND_DCREDIT=""
BF_FOUND_OCREDIT=""
BF_FOUND_MINCLASS=""
BF_FOUND_MAXREPEAT=""
BF_FOUND_MAXCLASSREPEAT=""
BF_FOUND_DICTCHECK=""
BF_FOUND_USERCHECK=""
BF_FOUND_ENFORCING=""
BF_FOUND_RETRY=""

# 현재 탐지값(재탐지 시 갱신)
FOUND_MINLEN=""
FOUND_LCREDIT=""
FOUND_UCREDIT=""
FOUND_DCREDIT=""
FOUND_OCREDIT=""
FOUND_MINCLASS=""
FOUND_MAXREPEAT=""
FOUND_MAXCLASSREPEAT=""
FOUND_DICTCHECK=""
FOUND_USERCHECK=""
FOUND_ENFORCING=""
FOUND_RETRY=""

# 비준수 항목 목록
NONCOMPLIANT_ITEMS=()

# 백업 목록 추적
BACKUP_FILES=()

# 경로 생성
init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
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
    BACKUP_FILES+=("$BACKUP_FILE")
    log_backup "$src -> $name"
  else
    log_backup "$src no backup"
  fi
}

## pwquality.conf에서 key=value 값을 가져오는 함수
get_pwquality_value() {
  local key="$1"
  if [ -r "$FILE_PWQUALITY" ]; then
    # 마지막 설정 값만 가져옴 (중복 key가 있을 수 있음)
    grep -E "^[[:space:]]*${key}[[:space:]]*=" "$FILE_PWQUALITY" 2>/dev/null | tail -n1 | awk -F'=' '{
              v=$2
              sub(/[;#].*$/, "", v)
              gsub(/^[ \t]+|[ \t]+$/, "", v)
              print v
            }'
  fi
}

## HELPER: 숫자 비교 함수
num_ge() { awk -v a="$1" -v b="$2" 'BEGIN{ exit((a+0>=b+0)?0:1) }'; }
num_le() { awk -v a="$1" -v b="$2" 'BEGIN{ exit((a+0<=b+0)?0:1) }'; }

# credit 계열: 더 작을수록 강함(음수) => val <= req
credit_ok() {
  local val="$1" req="$2"
  [ -n "$val" ] || return 1
  val="$(printf '%s' "$val" | tr -d ' ')"
  num_le "$val" "$req"
}

# enabled 계열: 켜져야 함 => val >= req
enabled_ok() {
  local val="$1" req="$2"
  [ -n "$val" ] || return 1
  val="$(printf '%s' "$val" | tr -d ' ')"
  num_ge "$val" "$req"
}

# 제한 계열: 1 이상이면서 req 이하 => 1..req
le_pos_ok() {
  local val="$1" req="$2"
  [ -n "$val" ] || return 1
  val="$(printf '%s' "$val" | tr -d ' ')"
  awk -v a="$val" -v b="$req" 'BEGIN{ if (a+0>0 && a+0<=b+0) exit 0; else exit 1 }'
}

log_check() {
  local key="$1" val="$2" rule="$3" pass="$4"
  if [ "$pass" = "yes" ]; then
    log_ok "Checked ${key} -> ${val:-<none>} (${rule})"
  else
    log_detected "Checked ${key} -> ${val:-<none>} (${rule})"
  fi
}

add_noncompliant() {
  local key="$1"
  NONCOMPLIANT_ITEMS+=("$key")
}

print_detect_details() {
  log "-------------------- Detected Values ---------------------------"

  local pass

  # minlen (>=)
  pass="yes"
  ([ -n "$FOUND_MINLEN" ] && num_ge "$FOUND_MINLEN" "$REQUIRED_MINLEN") || pass="no"
  log_check "minlen" "$FOUND_MINLEN" ">= $REQUIRED_MINLEN" "$pass"

  # credits (<=)
  pass="yes"; credit_ok "$FOUND_LCREDIT" "$REQUIRED_LCREDIT" || pass="no"
  log_check "lcredit" "$FOUND_LCREDIT" "<= $REQUIRED_LCREDIT" "$pass"

  pass="yes"; credit_ok "$FOUND_UCREDIT" "$REQUIRED_UCREDIT" || pass="no"
  log_check "ucredit" "$FOUND_UCREDIT" "<= $REQUIRED_UCREDIT" "$pass"

  pass="yes"; credit_ok "$FOUND_DCREDIT" "$REQUIRED_DCREDIT" || pass="no"
  log_check "dcredit" "$FOUND_DCREDIT" "<= $REQUIRED_DCREDIT" "$pass"

  pass="yes"; credit_ok "$FOUND_OCREDIT" "$REQUIRED_OCREDIT" || pass="no"
  log_check "ocredit" "$FOUND_OCREDIT" "<= $REQUIRED_OCREDIT" "$pass"

  # minclass (>=)
  pass="yes"
  ([ -n "$FOUND_MINCLASS" ] && num_ge "$FOUND_MINCLASS" "$REQUIRED_MINCLASS") || pass="no"
  log_check "minclass" "$FOUND_MINCLASS" ">= $REQUIRED_MINCLASS" "$pass"

  # maxrepeat / maxclassrepeat (1..req)
  pass="yes"; le_pos_ok "$FOUND_MAXREPEAT" "$REQUIRED_MAXREPEAT" || pass="no"
  log_check "maxrepeat" "$FOUND_MAXREPEAT" "1..$REQUIRED_MAXREPEAT" "$pass"

  pass="yes"; le_pos_ok "$FOUND_MAXCLASSREPEAT" "$REQUIRED_MAXCLASSREPEAT" || pass="no"
  log_check "maxclassrepeat" "$FOUND_MAXCLASSREPEAT" "1..$REQUIRED_MAXCLASSREPEAT" "$pass"

  # enabled (>=1)
  pass="yes"; enabled_ok "$FOUND_DICTCHECK" "$REQUIRED_DICTCHECK" || pass="no"
  log_check "dictcheck" "$FOUND_DICTCHECK" ">= $REQUIRED_DICTCHECK" "$pass"

  pass="yes"; enabled_ok "$FOUND_USERCHECK" "$REQUIRED_USERCHECK" || pass="no"
  log_check "usercheck" "$FOUND_USERCHECK" ">= $REQUIRED_USERCHECK" "$pass"

  pass="yes"; enabled_ok "$FOUND_ENFORCING" "$REQUIRED_ENFORCING" || pass="no"
  log_check "enforcing" "$FOUND_ENFORCING" ">= $REQUIRED_ENFORCING" "$pass"

  # retry (1..req)
  pass="yes"; le_pos_ok "$FOUND_RETRY" "$REQUIRED_RETRY" || pass="no"
  log_check "retry" "$FOUND_RETRY" "1..$REQUIRED_RETRY" "$pass"
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --yes|--remediate|--apply|-y)
        DO_REMEDIATE="yes"
        ;;
      --no|--check-only|--dry-run|-n)
        DO_REMEDIATE="no"
        ;;
      *)
        ;;
    esac
    shift
  done
}


detect_core() {
  NONCOMPLIANT_ITEMS=()

  FOUND_MINLEN="$(get_pwquality_value "minlen")"
  FOUND_LCREDIT="$(get_pwquality_value "lcredit")"
  FOUND_UCREDIT="$(get_pwquality_value "ucredit")"
  FOUND_DCREDIT="$(get_pwquality_value "dcredit")"
  FOUND_OCREDIT="$(get_pwquality_value "ocredit")"
  FOUND_MINCLASS="$(get_pwquality_value "minclass")"
  FOUND_MAXREPEAT="$(get_pwquality_value "maxrepeat")"
  FOUND_MAXCLASSREPEAT="$(get_pwquality_value "maxclassrepeat")"
  FOUND_DICTCHECK="$(get_pwquality_value "dictcheck")"
  FOUND_USERCHECK="$(get_pwquality_value "usercheck")"
  FOUND_ENFORCING="$(get_pwquality_value "enforcing")"
  FOUND_RETRY="$(get_pwquality_value "retry")"

  # 기본 FAIL 가정 후 PASS 조건 충족 시 PASS
  DETECT_STATUS="PASS"

  # minlen (>=)
  if ! ([ -n "$FOUND_MINLEN" ] && num_ge "$FOUND_MINLEN" "$REQUIRED_MINLEN"); then
    DETECT_STATUS="FAIL"; add_noncompliant "minlen"
  fi

  # credits (<= -1)
  credit_ok "$FOUND_LCREDIT" "$REQUIRED_LCREDIT" || { DETECT_STATUS="FAIL"; add_noncompliant "lcredit"; }
  credit_ok "$FOUND_UCREDIT" "$REQUIRED_UCREDIT" || { DETECT_STATUS="FAIL"; add_noncompliant "ucredit"; }
  credit_ok "$FOUND_DCREDIT" "$REQUIRED_DCREDIT" || { DETECT_STATUS="FAIL"; add_noncompliant "dcredit"; }
  credit_ok "$FOUND_OCREDIT" "$REQUIRED_OCREDIT" || { DETECT_STATUS="FAIL"; add_noncompliant "ocredit"; }

  # minclass (>=)
  if ! ([ -n "$FOUND_MINCLASS" ] && num_ge "$FOUND_MINCLASS" "$REQUIRED_MINCLASS"); then
    DETECT_STATUS="FAIL"; add_noncompliant "minclass"
  fi

  # maxrepeat / maxclassrepeat (1..req)
  le_pos_ok "$FOUND_MAXREPEAT" "$REQUIRED_MAXREPEAT" || { DETECT_STATUS="FAIL"; add_noncompliant "maxrepeat"; }
  le_pos_ok "$FOUND_MAXCLASSREPEAT" "$REQUIRED_MAXCLASSREPEAT" || { DETECT_STATUS="FAIL"; add_noncompliant "maxclassrepeat"; }

  # enabled (>=1)
  enabled_ok "$FOUND_DICTCHECK" "$REQUIRED_DICTCHECK" || { DETECT_STATUS="FAIL"; add_noncompliant "dictcheck"; }
  enabled_ok "$FOUND_USERCHECK" "$REQUIRED_USERCHECK" || { DETECT_STATUS="FAIL"; add_noncompliant "usercheck"; }
  enabled_ok "$FOUND_ENFORCING" "$REQUIRED_ENFORCING" || { DETECT_STATUS="FAIL"; add_noncompliant "enforcing"; }

  # retry (1..req)
  le_pos_ok "$FOUND_RETRY" "$REQUIRED_RETRY" || { DETECT_STATUS="FAIL"; add_noncompliant "retry"; }

  # 최초 탐지값 저장
  if [ "$BF_SAVED" = "no" ]; then
    BF_DETECT_STATUS="$DETECT_STATUS"
    BF_FOUND_MINLEN="$FOUND_MINLEN"
    BF_FOUND_LCREDIT="$FOUND_LCREDIT"
    BF_FOUND_UCREDIT="$FOUND_UCREDIT"
    BF_FOUND_DCREDIT="$FOUND_DCREDIT"
    BF_FOUND_OCREDIT="$FOUND_OCREDIT"
    BF_FOUND_MINCLASS="$FOUND_MINCLASS"
    BF_FOUND_MAXREPEAT="$FOUND_MAXREPEAT"
    BF_FOUND_MAXCLASSREPEAT="$FOUND_MAXCLASSREPEAT"
    BF_FOUND_DICTCHECK="$FOUND_DICTCHECK"
    BF_FOUND_USERCHECK="$FOUND_USERCHECK"
    BF_FOUND_ENFORCING="$FOUND_ENFORCING"
    BF_FOUND_RETRY="$FOUND_RETRY"
    BF_SAVED="yes"
  fi
}

detect() {
  log "==============================================================="
  log "             [U-02] Linux Security Assessment"
  log "==============================================================="
  log_info "assessment time: $TS"
  log_info "assessment file: $FILE_PWQUALITY"

  detect_core

  log "==================== Detect Result ============================="
  if [ "$DETECT_STATUS" = "PASS" ]; then
    log_ok "Detect Status: PASS"
    log_ok "Password Policy Weak: NO"
    log_ok "Noncompliant items: NONE"
  else
    log_detected "Detect Status: FAIL"
    log_detected "Password Policy Weak: YES"
    log_detected "Noncompliant items: $(IFS=,; echo "${NONCOMPLIANT_ITEMS[*]}")"
  fi
  print_detect_details
  log "==============================================================="
}


update_last_pwquality_kv() {
  local key="$1" val="$2"
  local tmp

  tmp="$(mktemp)" || return 1
  trap 'rm -f "$tmp"' RETURN

  # 원본 권한/소유 유지(루트 실행 전제)
  chmod --reference="$FILE_PWQUALITY" "$tmp" 2>/dev/null || true
  chown --reference="$FILE_PWQUALITY" "$tmp" 2>/dev/null || true

  awk -v k="$key" -v v="$val" '
    BEGIN { re="^[[:space:]]*"k"[[:space:]]*="; last=0 }
    {
      lines[NR] = $0
      if ($0 ~ re && $0 !~ /^[[:space:]]*[#;]/) last = NR
    }
    END {
      if (last == 0) exit 1
      for (i = 1; i <= NR; i++) {
        if (i == last) {
          line = lines[i]

          comment = ""
          body = line
          if (match(body, /[;#].*/)) {
            comment = substr(body, RSTART)
            body = substr(body, 1, RSTART-1)
          }

          sub(re "[^;#]*", k"="v, body)

          sub(/[[:space:]]*$/, "", body)
          lines[i] = body (comment != "" ? " " comment : "")
        }
        print lines[i]
      }
    }
  ' "$FILE_PWQUALITY" > "$tmp" || return 1

  mv -f "$tmp" "$FILE_PWQUALITY" || return 1
  trap - RETURN
}


remediate(){
  if [ "$DETECT_STATUS" = "PASS" ]; then
    REMEDIATE_STATUS="PASS"
    log_info "Not vulnerable. Remediation skipped."
    return 0
  fi

  ## 수정 시 root 권한 권장
  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    log_error "Root privileges are required for remediation. Run with sudo."
    REMEDIATE_STATUS="FAIL"
    return 1
  fi

  log_detected "The current password policy does not meet the security baseline."
  
  # 옵션이 있으면 질문 생략, 없으면 질문
  if [ "$DO_REMEDIATE" = "ask" ]; then
    read -rp "Proceed with remediation? (Y/n): " answer
    case "$answer" in
      [Yy]|"") DO_REMEDIATE="yes" ;;
      [Nn]) DO_REMEDIATE="no" ;;
      *) DO_REMEDIATE="yes" ;;
    esac
  fi

  log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

  if [ "$DO_REMEDIATE" = "no" ]; then
    log_info "Remediation skipped by user request."
    REMEDIATE_STATUS="FAIL"
    log "==================== Remediate Result ========================="
    log_detected "Remediate Status: FAIL"
    log_detected "Password Policy Weak: YES"
    log_detected "Noncompliant items: $(IFS=,; echo "${NONCOMPLIANT_ITEMS[*]}")"
    log "==============================================================="
    return 0
  fi

  log "========================= Remediation ========================="

  backup "$FILE_PWQUALITY"



  # 파일이 없으면 새로 생성
  if [ ! -e "$FILE_PWQUALITY" ]; then
    touch "$FILE_PWQUALITY" && chmod 644 "$FILE_PWQUALITY" || {
      log_error "Failed to create $FILE_PWQUALITY"
      REMEDIATE_STATUS="FAIL"
      return 1
    }
  fi

  ## 원하는 설정
  desired_settings=(
    "minlen=$REQUIRED_MINLEN"
    "lcredit=$REQUIRED_LCREDIT"
    "ucredit=$REQUIRED_UCREDIT"
    "dcredit=$REQUIRED_DCREDIT"
    "ocredit=$REQUIRED_OCREDIT"
    "difok=10"                      # 이전 문자와 겹치지 않도록 최소 변경 수
    "minclass=$REQUIRED_MINCLASS"
    "maxrepeat=$REQUIRED_MAXREPEAT"
    "maxclassrepeat=$REQUIRED_MAXCLASSREPEAT"
    "dictcheck=$REQUIRED_DICTCHECK"
    "usercheck=$REQUIRED_USERCHECK"
    "enforcing=$REQUIRED_ENFORCING"
    "retry=$REQUIRED_RETRY"
  )

  total_fail=0

  ## 각 key=value 업데이트
  for kv in "${desired_settings[@]}"; do
    key="$(printf '%s' "$kv" | cut -d= -f1)"
    val="$(printf '%s' "$kv" | cut -d= -f2-)"
    if grep -Eq "^[[:space:]]*${key}[[:space:]]*=" "$FILE_PWQUALITY"; then
      update_last_pwquality_kv "$key" "$val" && log_patched "Updated $key -> $val" || { log_error "Failed to update $key"; ((total_fail++)); }
    else
      echo "${key}=${val}" >> "$FILE_PWQUALITY" && log_patched "Added $key -> $val" || { log_error "Failed to add $key"; ((total_fail++)); }
    fi
  done

  ## 조치 후 재탐지로 최종 상태 갱신
  detect_core

  log "==================== Remediate Result ========================="
  if [ "$DETECT_STATUS" = "PASS" ] && [ "$total_fail" -eq 0 ]; then
    REMEDIATE_STATUS="PASS"
    log_ok "Remediate Status: PASS"
    log_ok "Password Policy Weak: NO"
    log_ok "Noncompliant items: NONE"
  else
    REMEDIATE_STATUS="FAIL"
    log_detected "Remediate Status: FAIL"
    log_detected "Password Policy Weak: YES"
    log_detected "Noncompliant items: $(IFS=,; echo "${NONCOMPLIANT_ITEMS[*]}")"
  fi
  log "==============================================================="
}

## JSON 출력
write_json() {
    cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["IA-5", "IA-2"],
  "check_target": "Password complexity configuration",
  "discussion": "Good: Password complexity policy is enforced (minlen >= ${REQUIRED_MINLEN}, credits set, and additional checks enabled).\\nVulnerable: Password complexity policy is missing or weaker than the baseline.",
  "check_content": "Verify ${FILE_PWQUALITY} contains minlen >= ${REQUIRED_MINLEN}, lcredit/ucredit/dcredit/ocredit <= -1, minclass >= ${REQUIRED_MINCLASS}, maxrepeat <= ${REQUIRED_MAXREPEAT}, maxclassrepeat <= ${REQUIRED_MAXCLASSREPEAT}, dictcheck/usercheck/enforcing enabled, retry <= ${REQUIRED_RETRY}.",
  "fix_text": "Edit ${FILE_PWQUALITY} to include minlen=${REQUIRED_MINLEN} lcredit=${REQUIRED_LCREDIT} ucredit=${REQUIRED_UCREDIT} dcredit=${REQUIRED_DCREDIT} ocredit=${REQUIRED_OCREDIT} difok=10 minclass=${REQUIRED_MINCLASS} maxrepeat=${REQUIRED_MAXREPEAT} maxclassrepeat=${REQUIRED_MAXCLASSREPEAT} dictcheck=${REQUIRED_DICTCHECK} usercheck=${REQUIRED_USERCHECK} enforcing=${REQUIRED_ENFORCING} retry=${REQUIRED_RETRY}.",
  "payload": {
    "severity": "high",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": ["Brute Force", "Password Guessing", "Password Cracking", "Password Spraying", "Credential Stuffing", "Unsecured Credentials", "Valid Accounts"],
    "TTP": ["T1110", "T1110.001", "T1110.002", "T1110.003", "T1110.004", "T1078", "T1552"],
    "files_checked": ["$FILE_PWQUALITY"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$BF_DETECT_STATUS",
      "pwquality_minlen": "${BF_FOUND_MINLEN:-<none>}",
      "pwquality_lcredit": "${BF_FOUND_LCREDIT:-<none>}",
      "pwquality_ucredit": "${BF_FOUND_UCREDIT:-<none>}",
      "pwquality_dcredit": "${BF_FOUND_DCREDIT:-<none>}",
      "pwquality_ocredit": "${BF_FOUND_OCREDIT:-<none>}",
      "pwquality_minclass": "${BF_FOUND_MINCLASS:-<none>}",
      "pwquality_maxrepeat": "${BF_FOUND_MAXREPEAT:-<none>}",
      "pwquality_maxclassrepeat": "${BF_FOUND_MAXCLASSREPEAT:-<none>}",
      "pwquality_dictcheck": "${BF_FOUND_DICTCHECK:-<none>}",
      "pwquality_usercheck": "${BF_FOUND_USERCHECK:-<none>}",
      "pwquality_enforcing": "${BF_FOUND_ENFORCING:-<none>}",
      "pwquality_retry": "${BF_FOUND_RETRY:-<none>}"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "pwquality_minlen": "${FOUND_MINLEN:-<none>}",
      "pwquality_lcredit": "${FOUND_LCREDIT:-<none>}",
      "pwquality_ucredit": "${FOUND_UCREDIT:-<none>}",
      "pwquality_dcredit": "${FOUND_DCREDIT:-<none>}",
      "pwquality_ocredit": "${FOUND_OCREDIT:-<none>}",
      "pwquality_minclass": "${FOUND_MINCLASS:-<none>}",
      "pwquality_maxrepeat": "${FOUND_MAXREPEAT:-<none>}",
      "pwquality_maxclassrepeat": "${FOUND_MAXCLASSREPEAT:-<none>}",
      "pwquality_dictcheck": "${FOUND_DICTCHECK:-<none>}",
      "pwquality_usercheck": "${FOUND_USERCHECK:-<none>}",
      "pwquality_enforcing": "${FOUND_ENFORCING:-<none>}",
      "pwquality_retry": "${FOUND_RETRY:-<none>}"
    }
  ]
}
EOF
}

main() {
  parse_args "$@"
  init_path

  detect

  INITIAL_DETECT_STATUS="$DETECT_STATUS"

  remediate
  write_json

  if [ "${INITIAL_DETECT_STATUS:-$DETECT_STATUS}" = "FAIL" ]; then
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"

    for f in "${BACKUP_FILES[@]}"; do
      log_info "$f"
    done

    log_info "Exit."
  fi
}

main "$@"