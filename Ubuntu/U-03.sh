#!/bin/bash
# U-03: 계정 잠금 임계값 설정

# --- 변수 설정 ---
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="$DIR/logs/U-03.log"
JSON_FILE="$DIR/results/U-03.json"
BACKUP_DIR="$DIR/backup/U-03"

RECHECK_MODE="no" # 재점검일 때 출력 일부 숨김

# 점검 후보 파일
FILE_SYSTEM_AUTH="/etc/pam.d/system-auth"
FILE_FAILLOCK="/etc/security/faillock.conf"

# 결과 상태
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

# 탐지/조치 관련 값
LOCK_LIMIT_REQUIRED=10
LOCK_LIMIT_FOUND=""          # 탐지된 deny 값(대표 1개)
LOCK_SOURCES=()              # 탐지 출처(파일:라인)
DETECTED_ENGINE=""           # faillock.conf | pam_tally | pam_faillock | none

# 수정 전 상태 저장
BF_SAVED="no"
BF_LOCK_LIMIT_FOUND=""
BF_DETECT_STATUS="FAIL"
BF_DETECTED_ENGINE=""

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


# faillock.conf 에서 deny 값 추출(주석 제외)
parse_faillock_conf_deny() {
  local f="$1"
  # 주석(#) 제외하고 deny = 숫자 형태만 추출
  sed -e '/^[[:space:]]*#/d' "$f" 2>/dev/null \
  | grep -E '^[[:space:]]*deny[[:space:]]*=' 2>/dev/null \
  | head -n 1 \
  | sed -E 's/.*=[[:space:]]*([0-9]+).*/\1/'
}

# system-auth에서 pam_tally.so deny 추출
parse_system_auth_pam_tally_deny() {
  local f="$1"
  sed -e '/^[[:space:]]*#/d' "$f" 2>/dev/null \
  | grep -E 'pam_tally\.so' 2>/dev/null \
  | grep -E 'deny=[0-9]+' 2>/dev/null \
  | head -n 1 \
  | sed -E 's/.*deny=([0-9]+).*/\1/'
}

# system-auth에서 pam_faillock.so deny 추출
parse_system_auth_pam_faillock_deny() {
  local f="$1"
  sed -e '/^[[:space:]]*#/d' "$f" 2>/dev/null \
  | grep -E 'pam_faillock\.so' 2>/dev/null \
  | grep -E 'deny=[0-9]+' 2>/dev/null \
  | head -n 1 \
  | sed -E 's/.*deny=([0-9]+).*/\1/'
}

# 근거 라인
find_sources() {
  local f="$1" pat="$2"
  [ -r "$f" ] && grep -nE "$pat" "$f" 2>/dev/null | head -n 5
}

# 1. 점검
detect() {
  LOCK_LIMIT_FOUND=""
  LOCK_SOURCES=()
  DETECTED_ENGINE="none"

  log "============================================================"
  log "      [U-03] Account lockout threshold (<= 10)"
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
      deny="$(parse_faillock_conf_deny "$FILE_FAILLOCK" || true)"
      if [ -n "${deny:-}" ]; then
        LOCK_LIMIT_FOUND="$deny"
        DETECTED_ENGINE="faillock.conf"
        while IFS= read -r line; do
          [ -n "$line" ] && LOCK_SOURCES+=("$FILE_FAILLOCK:$line")
        done < <(find_sources "$FILE_FAILLOCK" '^[[:space:]]*deny[[:space:]]*=' || true)
      fi
    fi
  fi

  # 2순위: system-auth pam_tally
  if [ -z "${LOCK_LIMIT_FOUND:-}" ] && [ -f "$FILE_SYSTEM_AUTH" ]; then
    if [ ! -r "$FILE_SYSTEM_AUTH" ]; then
      log_error "Cannot read $FILE_SYSTEM_AUTH"
    else
      local deny_tally=""
      deny_tally="$(parse_system_auth_pam_tally_deny "$FILE_SYSTEM_AUTH" || true)"
      if [ -n "${deny_tally:-}" ]; then
        LOCK_LIMIT_FOUND="$deny_tally"
        DETECTED_ENGINE="pam_tally"
        while IFS= read -r line; do
          [ -n "$line" ] && LOCK_SOURCES+=("$FILE_SYSTEM_AUTH:$line")
        done < <(find_sources "$FILE_SYSTEM_AUTH" 'pam_tally\.so.*deny=[0-9]+' || true)
      fi
    fi
  fi

  # 3순위: system-auth pam_faillock
  if [ -z "${LOCK_LIMIT_FOUND:-}" ] && [ -f "$FILE_SYSTEM_AUTH" ]; then
    if [ ! -r "$FILE_SYSTEM_AUTH" ]; then
      log_error "Cannot read $FILE_SYSTEM_AUTH"
    else
      local deny_faillock=""
      deny_faillock="$(parse_system_auth_pam_faillock_deny "$FILE_SYSTEM_AUTH" || true)"
      if [ -n "${deny_faillock:-}" ]; then
        LOCK_LIMIT_FOUND="$deny_faillock"
        DETECTED_ENGINE="pam_faillock"
        while IFS= read -r line; do
          [ -n "$line" ] && LOCK_SOURCES+=("$FILE_SYSTEM_AUTH:$line")
        done < <(find_sources "$FILE_SYSTEM_AUTH" 'pam_faillock\.so.*deny=[0-9]+' || true)
      fi
    fi
  fi

  # 판정
  DETECT_STATUS="FAIL"
  if [ -n "${LOCK_LIMIT_FOUND:-}" ] && [ "$LOCK_LIMIT_FOUND" -le "$LOCK_LIMIT_REQUIRED" ] 2>/dev/null; then
    DETECT_STATUS="PASS"
  fi

  # 수정 전 값 저장(최초 1회)
  if [ "$BF_SAVED" = "no" ]; then
    BF_DETECT_STATUS="$DETECT_STATUS"
    BF_LOCK_LIMIT_FOUND="${LOCK_LIMIT_FOUND:-}"
    BF_SAVED="yes"
    BF_DETECTED_ENGINE="$DETECTED_ENGINE"
  fi

  if [ "$DETECT_STATUS" = "FAIL" ]; then
    log_detected "Detect Status: FAIL"
  else
    log_ok "Detect Status: PASS"
  fi

  log_info "Detected engine: $DETECTED_ENGINE"
  if [ -n "${LOCK_LIMIT_FOUND:-}" ]; then
    log_info "Detected lock limit (deny): $LOCK_LIMIT_FOUND"
  else
    log_detected "Detected lock limit (deny): NOT FOUND"
  fi

  if [ "${#LOCK_SOURCES[@]}" -gt 0 ] && [ "$RECHECK_MODE" != "yes" ]; then
    log_info "Evidence (top):"
    for s in "${LOCK_SOURCES[@]}"; do
      log "  - $s"
    done
  fi

  log "============================================================"
}

# 2. 수정 단계
remediate() {
  local total_fail=0
  local DO_REMEDIATE="no"

  # 취약하지 않으면 조치 X
  if [ "$DETECT_STATUS" != "FAIL" ]; then
    log_info "Not vulnerable. Remediation skipped."
    REMEDIATE_STATUS="PASS"
    return 0
  fi

  # 인자 기반 자동 조치(선택): -y / --yes
  if [ "${1:-}" = "-y" ] || [ "${1:-}" = "--yes" ]; then
    DO_REMEDIATE="yes"
    log_file "[INFO] Proceed with remediation? (Y/n): yes (by arg)"
  else
    read -rp "Proceed with remediation? (Y/n): " answer
    case "$answer" in
      [Yy]|"") DO_REMEDIATE="yes" ;;
      [Nn]) DO_REMEDIATE="no" ;;
      *) DO_REMEDIATE="yes" ;;
    esac
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"
  fi

  if [ "$DO_REMEDIATE" = "no" ]; then
    log_info "Remediation skipped by user request."
    REMEDIATE_STATUS="FAIL"
    log "====================== Remediate Result ======================="
    log_detected "Remediate Status: FAIL"
    log_detected "System remains vulnerable (user skipped remediation)."
    log "==============================================================="
    return 0
  fi

  log "========================= Remediation ========================="

  # 어떤 엔진으로 조치할지 결정(탐지 엔진 우선, 없으면 faillock.conf 우선)
  local engine="$DETECTED_ENGINE"
  if [ "$engine" = "none" ] && [ -f "$FILE_FAILLOCK" ]; then
    engine="faillock.conf"
  fi

  case "$engine" in
    "faillock.conf")
      backup "$FILE_FAILLOCK"

      if [ ! -f "$FILE_FAILLOCK" ]; then
        log_error "$FILE_FAILLOCK not found"
        ((total_fail++))
      else
        # deny 라인이 있으면 값 교체, 없으면 추가
        if grep -Eq '^[[:space:]]*deny[[:space:]]*=' "$FILE_FAILLOCK" 2>/dev/null; then
          sed -i -E "s/^[[:space:]]*deny[[:space:]]*=[[:space:]]*[0-9]+/deny = ${LOCK_LIMIT_REQUIRED}/" "$FILE_FAILLOCK" || ((total_fail++))
          log_patched "$FILE_FAILLOCK: set deny = $LOCK_LIMIT_REQUIRED"
        else
          printf "\n# Set by U-03 remediation\n" >> "$FILE_FAILLOCK" || ((total_fail++))
          printf "deny = %s\n" "$LOCK_LIMIT_REQUIRED" >> "$FILE_FAILLOCK" || ((total_fail++))
          log_patched "$FILE_FAILLOCK: added deny = $LOCK_LIMIT_REQUIRED"
        fi
      fi
      ;;
    "pam_tally"|"pam_faillock")
      backup "$FILE_SYSTEM_AUTH"

      if [ ! -f "$FILE_SYSTEM_AUTH" ]; then
        log_error "$FILE_SYSTEM_AUTH not found"
        ((total_fail++))
      else
        if [ "$engine" = "pam_tally" ]; then
          if grep -Eq 'pam_tally\.so' "$FILE_SYSTEM_AUTH"; then
            # deny=숫자 있으면 교체
            sed -i -E "s/(pam_tally\.so[^#\n]*)(deny=)[0-9]+/\1\2${LOCK_LIMIT_REQUIRED}/g" "$FILE_SYSTEM_AUTH" || ((total_fail++))
            # deny= 없으면 끝에 추가
            sed -i -E "/pam_tally\.so/ { /deny=[0-9]+/! s/\$/ deny=${LOCK_LIMIT_REQUIRED}/ }" "$FILE_SYSTEM_AUTH" || ((total_fail++))
            log_patched "$FILE_SYSTEM_AUTH: set/added deny=$LOCK_LIMIT_REQUIRED for pam_tally.so"
          else
            log_error "pam_tally.so line not found in $FILE_SYSTEM_AUTH"
            ((total_fail++))
          fi
        else
          if grep -Eq 'pam_faillock\.so' "$FILE_SYSTEM_AUTH"; then
            sed -i -E "s/(pam_faillock\.so[^#\n]*)(deny=)[0-9]+/\1\2${LOCK_LIMIT_REQUIRED}/g" "$FILE_SYSTEM_AUTH" || ((total_fail++))
            sed -i -E "/pam_faillock\.so/ { /deny=[0-9]+/! s/\$/ deny=${LOCK_LIMIT_REQUIRED}/ }" "$FILE_SYSTEM_AUTH" || ((total_fail++))
            log_patched "$FILE_SYSTEM_AUTH: set/added deny=$LOCK_LIMIT_REQUIRED for pam_faillock.so"
          else
            log_error "pam_faillock.so line not found in $FILE_SYSTEM_AUTH"
            ((total_fail++))
          fi
        fi
      fi
      ;;
    *)
      log_error "No supported configuration source found to remediate."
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


# 3. JSON
write_json() {
  cat >"$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["IA-5", "AC-7"],
  "check_target": "Set account lockout threshold",
  "discussion": "Good: Account lockout threshold is configured to 10 or fewer failed authentication attempts.\nVulnerable: Account lockout threshold is not configured, or is configured to a value greater than 10.",
  "check_content": "[Linux]\n#cat /etc/security/faillock.conf\n(Check deny value)\n\nor\n\n#cat /etc/pam.d/system-auth\n(Check pam_tally.so or pam_faillock.so lines for deny=<N>)",
  "fix_text": "[Linux]\nStep 1) Set account lockout threshold to 10 or less.\n- If using /etc/security/faillock.conf: set 'deny = 10'\n- If using PAM in /etc/pam.d/system-auth: set 'deny=10' on pam_tally.so or pam_faillock.so lines",
  "payload": {
    "severity": "high",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": ["Brute Force Attack", "Dictionary Attack", "Account compromise due to repeated login failures"],
    "TTP": ["T1110"],
    "files_checked": ["$FILE_FAILLOCK", "$FILE_SYSTEM_AUTH"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$BF_DETECT_STATUS",
      "lock_limit_found": "${BF_LOCK_LIMIT_FOUND:-}",
      "engine": "$BF_DETECTED_ENGINE"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "lock_limit_found": "${LOCK_LIMIT_FOUND:-}",
      "engine": "$DETECTED_ENGINE"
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