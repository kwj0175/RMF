#!/bin/bash
# U-03: 계정 잠금 임계값 설정

# --- 변수 설정 ---
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="$DIR/logs/U-03.log"
JSON_FILE="$DIR/results/U-03.json"
BACKUP_DIR="$DIR/backup/U-03"

RECHECK_MODE="no"
_AUTO_ARG="${1:-}"

# 점검 파일
FILE_SYSTEM_AUTH="/etc/pam.d/system-auth"
FILE_FAILLOCK="/etc/security/faillock.conf"

# 요구 값
REQUIRED_DENY=10      # 1 <= deny <= 10
REQUIRED_UNLOCK_TIME=1 # > 0 이면 설정된 것으로 판정

# 탐지 결과
DETECTED_ENGINE="none"   # faillock.conf | pam_tally | pam_faillock | none
FOUND_DENY=""
FOUND_UNLOCK_TIME=""
FOUND_NO_MAGIC_ROOT="no" # pam_tally 전용
FOUND_RESET="no"         # pam_tally 전용

# 수정 전 상태 저장
BF_SAVED="no"
BF_DETECT_STATUS="FAIL"
BF_DETECTED_ENGINE=""
BF_FOUND_DENY=""
BF_FOUND_UNLOCK_TIME=""
BF_FOUND_NO_MAGIC_ROOT="no"
BF_FOUND_RESET="no"

# 비준수 항목 목록
NONCOMPLIANT_ITEMS=()

# 결과 상태
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

# 백업 목록 추적
BACKUP_FILES=()

# -----------------------------
# 경로/로그/백업
# -----------------------------
init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
}

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }
log_info()     { echo -e "\033[37m[INFO] $*\033[0m";        log_file "[INFO] $*"; }
log_ok()       { echo -e "\033[32m\033[1m[OK] $*\033[0m";   log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_error()    { echo -e "\033[31m\033[1m[ERROR] $*\033[0m"; log_file "[ERROR] $*"; }
log_backup()   { echo -e "\033[37m[BACKUP] $*\033[0m";      log_file "[BACKUP] $*"; }
log_patched()  { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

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

# -----------------------------
# 파싱 헬퍼
# -----------------------------

# faillock.conf 에서 key 값 추출 (주석 제외)
parse_faillock_conf() {
  local f="$1" key="$2"
  sed -e '/^[[:space:]]*#/d' "$f" 2>/dev/null \
  | grep -E "^[[:space:]]*${key}[[:space:]]*=" 2>/dev/null \
  | head -n 1 \
  | sed -E "s/.*=[[:space:]]*//"
}

# pam 라인에서 option=value 추출
parse_pam_option() {
  local line="$1" key="$2"
  printf '%s' "$line" | grep -oE "${key}=[^[:space:]]+" | head -n1 | cut -d= -f2
}

# pam 라인에서 플래그(값 없는 옵션) 존재 여부 확인
pam_has_flag() {
  local line="$1" flag="$2"
  printf '%s' "$line" | grep -qE "(^|[[:space:]])${flag}([[:space:]]|$)"
}

# -----------------------------
# 1. 점검
# -----------------------------
detect() {
  FOUND_DENY=""
  FOUND_UNLOCK_TIME=""
  FOUND_NO_MAGIC_ROOT="no"
  FOUND_RESET="no"
  DETECTED_ENGINE="none"
  NONCOMPLIANT_ITEMS=()

  log "============================================================"
  log "      [U-03] Account lockout threshold"
  log "============================================================"
  log_info "assessment time: $(date '+%Y-%m-%d %H:%M:%S')"
  log_info "assessment files: $FILE_FAILLOCK, $FILE_SYSTEM_AUTH"
  log "============================================================"

  # 1순위: faillock.conf
  if [ -f "$FILE_FAILLOCK" ]; then
    if [ ! -r "$FILE_FAILLOCK" ]; then
      log_error "Cannot read $FILE_FAILLOCK"
    else
      local deny=""
      deny="$(parse_faillock_conf "$FILE_FAILLOCK" "deny" || true)"
      if [ -n "${deny:-}" ]; then
        DETECTED_ENGINE="faillock.conf"
        FOUND_DENY="$deny"
        FOUND_UNLOCK_TIME="$(parse_faillock_conf "$FILE_FAILLOCK" "unlock_time" || true)"
        # faillock.conf 에서는 no_magic_root / reset 항목 없음
      fi
    fi
  fi

  # 2순위: system-auth pam_tally.so
  if [ "$DETECTED_ENGINE" = "none" ] && [ -f "$FILE_SYSTEM_AUTH" ]; then
    if [ ! -r "$FILE_SYSTEM_AUTH" ]; then
      log_error "Cannot read $FILE_SYSTEM_AUTH"
    else
      local tally_auth_line tally_acct_line
      tally_auth_line="$(grep -v '^[[:space:]]*#' "$FILE_SYSTEM_AUTH" 2>/dev/null \
        | grep -E 'pam_tally\.so' | grep '^auth' | head -n1 || true)"
      tally_acct_line="$(grep -v '^[[:space:]]*#' "$FILE_SYSTEM_AUTH" 2>/dev/null \
        | grep -E 'pam_tally\.so' | grep '^account' | head -n1 || true)"

      if [ -n "${tally_auth_line:-}" ]; then
        DETECTED_ENGINE="pam_tally"
        FOUND_DENY="$(parse_pam_option "$tally_auth_line" "deny")"
        FOUND_UNLOCK_TIME="$(parse_pam_option "$tally_auth_line" "unlock_time")"
        pam_has_flag "$tally_auth_line" "no_magic_root" && FOUND_NO_MAGIC_ROOT="yes"
        pam_has_flag "$tally_acct_line" "reset" && FOUND_RESET="yes"
      fi
    fi
  fi

  # 3순위: system-auth pam_faillock.so
  if [ "$DETECTED_ENGINE" = "none" ] && [ -f "$FILE_SYSTEM_AUTH" ]; then
    if [ -r "$FILE_SYSTEM_AUTH" ]; then
      local faillock_auth_line
      faillock_auth_line="$(grep -v '^[[:space:]]*#' "$FILE_SYSTEM_AUTH" 2>/dev/null \
        | grep -E 'pam_faillock\.so' | grep '^auth' | head -n1 || true)"

      if [ -n "${faillock_auth_line:-}" ]; then
        DETECTED_ENGINE="pam_faillock"
        FOUND_DENY="$(parse_pam_option "$faillock_auth_line" "deny")"
        FOUND_UNLOCK_TIME="$(parse_pam_option "$faillock_auth_line" "unlock_time")"
        # pam_faillock.so 인라인 방식에는 no_magic_root / reset 항목 없음
      fi
    fi
  fi

  # 판정
  DETECT_STATUS="PASS"

  # deny: 1 <= deny <= REQUIRED_DENY (0은 잠금 비활성화로 취약)
  if [ -z "${FOUND_DENY:-}" ] || [ "$FOUND_DENY" -le 0 ] 2>/dev/null || [ "$FOUND_DENY" -gt "$REQUIRED_DENY" ] 2>/dev/null; then
    DETECT_STATUS="FAIL"; NONCOMPLIANT_ITEMS+=("deny")
  fi

  # unlock_time: > 0
  if [ -z "${FOUND_UNLOCK_TIME:-}" ] || [ "$FOUND_UNLOCK_TIME" -le 0 ] 2>/dev/null; then
    DETECT_STATUS="FAIL"; NONCOMPLIANT_ITEMS+=("unlock_time")
  fi

  # no_magic_root / reset: pam_tally 전용
  if [ "$DETECTED_ENGINE" = "pam_tally" ]; then
    if [ "$FOUND_NO_MAGIC_ROOT" != "yes" ]; then
      DETECT_STATUS="FAIL"; NONCOMPLIANT_ITEMS+=("no_magic_root")
    fi
    if [ "$FOUND_RESET" != "yes" ]; then
      DETECT_STATUS="FAIL"; NONCOMPLIANT_ITEMS+=("reset")
    fi
  fi

  # 엔진 자체가 없으면 FAIL
  if [ "$DETECTED_ENGINE" = "none" ]; then
    DETECT_STATUS="FAIL"
    NONCOMPLIANT_ITEMS+=("no_lockout_config")
  fi

  # 수정 전 값 저장(최초 1회)
  if [ "$BF_SAVED" = "no" ]; then
    BF_DETECT_STATUS="$DETECT_STATUS"
    BF_DETECTED_ENGINE="$DETECTED_ENGINE"
    BF_FOUND_DENY="${FOUND_DENY:-}"
    BF_FOUND_UNLOCK_TIME="${FOUND_UNLOCK_TIME:-}"
    BF_FOUND_NO_MAGIC_ROOT="$FOUND_NO_MAGIC_ROOT"
    BF_FOUND_RESET="$FOUND_RESET"
    BF_SAVED="yes"
  fi

  if [ "$DETECT_STATUS" = "FAIL" ]; then
    log_detected "Detect Status: FAIL"
    log_detected "Noncompliant items: $(IFS=,; echo "${NONCOMPLIANT_ITEMS[*]}")"
  else
    log_ok "Detect Status: PASS"
  fi

  log_info "Detected engine: $DETECTED_ENGINE"

  if [ "$RECHECK_MODE" != "yes" ]; then
    log_info "deny:          ${FOUND_DENY:-<none>}"
    log_info "unlock_time:   ${FOUND_UNLOCK_TIME:-<none>}"
    if [ "$DETECTED_ENGINE" = "pam_tally" ]; then
      log_info "no_magic_root: $FOUND_NO_MAGIC_ROOT"
      log_info "reset:         $FOUND_RESET"
    fi
  fi

  log "============================================================"
}

# -----------------------------
# 2. 수정
# -----------------------------
remediate() {
  local total_fail=0
  local DO_REMEDIATE="no"

  if [ "$DETECT_STATUS" != "FAIL" ]; then
    log_info "Not vulnerable. Remediation skipped."
    REMEDIATE_STATUS="PASS"
    return 0
  fi

  if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then
    DO_REMEDIATE="yes"
  elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no" ]; then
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
    log "====================== Remediate Result ======================="
    log_info "Remediate Status: SKIPPED"
    log "==============================================================="
    return 0
  fi

  log "========================= Remediation ========================="

  # 엔진 결정 (탐지 엔진 우선, 없으면 faillock.conf)
  local engine="$DETECTED_ENGINE"
  if [ "$engine" = "none" ]; then
    engine="faillock.conf"
  fi

  case "$engine" in
    "faillock.conf")
      backup "$FILE_FAILLOCK"

      # 파일 없으면 생성
      if [ ! -f "$FILE_FAILLOCK" ]; then
        touch "$FILE_FAILLOCK" && chmod 644 "$FILE_FAILLOCK" || { log_error "Failed to create $FILE_FAILLOCK"; ((total_fail++)); }
        log_patched "Created $FILE_FAILLOCK"
      fi

      # deny 설정
      if grep -Eq '^[[:space:]]*deny[[:space:]]*=' "$FILE_FAILLOCK" 2>/dev/null; then
        sed -i -E "s/^[[:space:]]*deny[[:space:]]*=.*/deny = ${REQUIRED_DENY}/" "$FILE_FAILLOCK" || ((total_fail++))
      else
        echo "deny = ${REQUIRED_DENY}" >> "$FILE_FAILLOCK" || ((total_fail++))
      fi
      log_patched "$FILE_FAILLOCK: set deny = $REQUIRED_DENY"

      # unlock_time 설정
      if grep -Eq '^[[:space:]]*unlock_time[[:space:]]*=' "$FILE_FAILLOCK" 2>/dev/null; then
        # 이미 양수 값이 있으면 유지, 없거나 0이면 120으로 설정
        local cur_ut
        cur_ut="$(parse_faillock_conf "$FILE_FAILLOCK" "unlock_time" || true)"
        if [ -z "${cur_ut:-}" ] || [ "$cur_ut" -le 0 ] 2>/dev/null; then
          sed -i -E "s/^[[:space:]]*unlock_time[[:space:]]*=.*/unlock_time = 120/" "$FILE_FAILLOCK" || ((total_fail++))
          log_patched "$FILE_FAILLOCK: set unlock_time = 120"
        else
          log_info "$FILE_FAILLOCK: unlock_time already set to $cur_ut, keeping"
        fi
      else
        echo "unlock_time = 120" >> "$FILE_FAILLOCK" || ((total_fail++))
        log_patched "$FILE_FAILLOCK: added unlock_time = 120"
      fi
      ;;

    "pam_tally")
      backup "$FILE_SYSTEM_AUTH"

      if [ ! -f "$FILE_SYSTEM_AUTH" ]; then
        log_error "$FILE_SYSTEM_AUTH not found"
        ((total_fail++))
      else
        # auth 라인: deny, unlock_time, no_magic_root 설정
        if grep -Eq 'pam_tally\.so' "$FILE_SYSTEM_AUTH"; then
          # deny 교체/추가
          sed -i -E "s/(auth[^#]*pam_tally\.so[^#]*)(deny=)[0-9]+/\1\2${REQUIRED_DENY}/" "$FILE_SYSTEM_AUTH" || ((total_fail++))
          sed -i -E "/auth.*pam_tally\.so/ { /deny=[0-9]+/! s/$/ deny=${REQUIRED_DENY}/ }" "$FILE_SYSTEM_AUTH" || ((total_fail++))
          # unlock_time 교체/추가
          sed -i -E "s/(auth[^#]*pam_tally\.so[^#]*)(unlock_time=)[0-9]+/\1\2120/" "$FILE_SYSTEM_AUTH" || ((total_fail++))
          sed -i -E "/auth.*pam_tally\.so/ { /unlock_time=[0-9]+/! s/$/ unlock_time=120/ }" "$FILE_SYSTEM_AUTH" || ((total_fail++))
          # no_magic_root 추가 (auth 라인)
          sed -i -E "/auth.*pam_tally\.so/ { /no_magic_root/! s/$/ no_magic_root/ }" "$FILE_SYSTEM_AUTH" || ((total_fail++))
          log_patched "$FILE_SYSTEM_AUTH: updated auth pam_tally.so (deny, unlock_time, no_magic_root)"
        else
          log_error "pam_tally.so auth line not found in $FILE_SYSTEM_AUTH"
          ((total_fail++))
        fi

        # account 라인: no_magic_root, reset 설정
        if grep -Eq '^account.*pam_tally\.so' "$FILE_SYSTEM_AUTH"; then
          sed -i -E "/^account.*pam_tally\.so/ { /no_magic_root/! s/$/ no_magic_root/ }" "$FILE_SYSTEM_AUTH" || ((total_fail++))
          sed -i -E "/^account.*pam_tally\.so/ { /reset/! s/$/ reset/ }" "$FILE_SYSTEM_AUTH" || ((total_fail++))
          log_patched "$FILE_SYSTEM_AUTH: updated account pam_tally.so (no_magic_root, reset)"
        else
          # account 라인 없으면 추가
          echo "account required /lib/security/pam_tally.so no_magic_root reset" >> "$FILE_SYSTEM_AUTH" || ((total_fail++))
          log_patched "$FILE_SYSTEM_AUTH: added account pam_tally.so line"
        fi
      fi
      ;;

    "pam_faillock")
      backup "$FILE_SYSTEM_AUTH"

      if [ ! -f "$FILE_SYSTEM_AUTH" ]; then
        log_error "$FILE_SYSTEM_AUTH not found"
        ((total_fail++))
      else
        # deny 교체/추가
        sed -i -E "s/(auth[^#]*pam_faillock\.so[^#]*)(deny=)[0-9]+/\1\2${REQUIRED_DENY}/" "$FILE_SYSTEM_AUTH" || ((total_fail++))
        sed -i -E "/auth.*pam_faillock\.so/ { /deny=[0-9]+/! s/$/ deny=${REQUIRED_DENY}/ }" "$FILE_SYSTEM_AUTH" || ((total_fail++))
        # unlock_time 교체/추가
        sed -i -E "s/(auth[^#]*pam_faillock\.so[^#]*)(unlock_time=)[0-9]+/\1\2120/" "$FILE_SYSTEM_AUTH" || ((total_fail++))
        sed -i -E "/auth.*pam_faillock\.so/ { /unlock_time=[0-9]+/! s/$/ unlock_time=120/ }" "$FILE_SYSTEM_AUTH" || ((total_fail++))
        log_patched "$FILE_SYSTEM_AUTH: updated pam_faillock.so (deny, unlock_time)"
      fi
      ;;

    *)
      log_error "No supported lockout configuration found to remediate."
      ((total_fail++))
      ;;
  esac

  # 재점검
  RECHECK_MODE="yes"
  detect >/dev/null 2>&1
  RECHECK_MODE="no"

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

# -----------------------------
# 3. JSON
# -----------------------------
write_json() {
  cat >"$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["IA-5", "AC-7"],
  "check_target": "Set account lockout threshold",
  "discussion": "Good: Account lockout is configured with deny <= ${REQUIRED_DENY}, unlock_time > 0, and (for pam_tally) no_magic_root and reset flags set.\nVulnerable: Lockout is not configured, deny=0 (disabled), deny > ${REQUIRED_DENY}, or unlock_time is missing.",
  "check_content": "[faillock.conf]\n#cat /etc/security/faillock.conf\ndeny = <N>, unlock_time = <N>\n\n[pam_tally]\n#cat /etc/pam.d/system-auth\nauth required pam_tally.so deny=<N> unlock_time=<N> no_magic_root\naccount required pam_tally.so no_magic_root reset",
  "fix_text": "[faillock.conf]\nSet deny = ${REQUIRED_DENY} and unlock_time = 120 in /etc/security/faillock.conf\n\n[pam_tally]\nauth required /lib/security/pam_tally.so deny=${REQUIRED_DENY} unlock_time=120 no_magic_root\naccount required /lib/security/pam_tally.so no_magic_root reset",
  "payload": {
    "severity": "high",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": ["Brute Force Attack", "Dictionary Attack"],
    "TTP": ["T1110"],
    "files_checked": ["$FILE_FAILLOCK", "$FILE_SYSTEM_AUTH"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$BF_DETECT_STATUS",
      "engine": "$BF_DETECTED_ENGINE",
      "deny": "${BF_FOUND_DENY:-<none>}",
      "unlock_time": "${BF_FOUND_UNLOCK_TIME:-<none>}",
      "no_magic_root": "$BF_FOUND_NO_MAGIC_ROOT",
      "reset": "$BF_FOUND_RESET"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "engine": "$DETECTED_ENGINE",
      "deny": "${FOUND_DENY:-<none>}",
      "unlock_time": "${FOUND_UNLOCK_TIME:-<none>}",
      "no_magic_root": "$FOUND_NO_MAGIC_ROOT",
      "reset": "$FOUND_RESET"
    }
  ]
}
EOF
}

# --- Main ---
main() {
  init_path

  if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    log_error "Root privileges are required. Run with sudo."
    exit 1
  fi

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
