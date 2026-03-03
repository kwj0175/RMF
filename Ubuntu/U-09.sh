#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         # 점검 실행 날짜(KST) EX: 2025-08-29T00:00:00+0900
DIR="$(cd "$(dirname "$0")" && pwd)"        # 점검 스크립트가 위치한 경로

LOG_FILE="$DIR/logs/U-09.log"            # 로그 파일 저장 경로 및 파일명
JSON_FILE="$DIR/results/U-09.json"           # 결과 파일 저장 경로 및 파일명(json형식)
BACKUP_DIR="$DIR/backup/U-09"

## 점검 할 파일명
TARGET_FILE="/etc/hosts"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
DO_REMEDIATE="ask"

# BF/AF 값
BF_OWNER=""; BF_GROUP=""; BF_MODE=""
AF_OWNER=""; AF_GROUP=""; AF_MODE=""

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
  ts="$(date '+%Y%m%d_%H%M%S')"
  base="$(basename "$src")"
  name="${base}.${ts}.bak"
  local backup_file="$BACKUP_DIR/$name"

  if [ -f "$src" ]; then
    cp -p -- "$src" "$backup_file"
    BACKUP_FILES+=("$backup_file")
    log_backup "$src -> $name"
    return 0
  else
    log_backup "$src no backup"
    return 1
  fi
}

collect_stat() {
  local path="$1"
  local prefix="$2"

  local owner group mode
  owner="$(stat -c '%U' "$path" 2>/dev/null || echo "unknown")"
  group="$(stat -c '%G' "$path" 2>/dev/null || echo "unknown")"
  mode="$(stat -c '%a' "$path" 2>/dev/null || echo "000")"

  if [ "$prefix" = "BF" ]; then
    BF_OWNER="$owner"; BF_GROUP="$group"; BF_MODE="$mode"
  else
    AF_OWNER="$owner"; AF_GROUP="$group"; AF_MODE="$mode"
  fi
}

is_good() {
  # 양호 기준: owner=root AND mode<=600
  [ "$1" = "root" ] && [ "${2:-999}" -le 600 ]
}

# 1. 탐지
detect() {
  log "============================================================"
  log "      [U-09] /etc/hosts owner and permission"
  log "============================================================"
  log_info "assessment time: $TS"
  log_info "assessment files: $TARGET_FILE"
  log "============================================================"

  log "======================= Detect Result ======================="

  if [ ! -e "$TARGET_FILE" ]; then
    DETECT_STATUS="FAIL"
    log_error "$TARGET_FILE not found"
    log_detected "Detect Status: FAIL"
    log "============================================================"
    return 0
  fi

  collect_stat "$TARGET_FILE" "BF"

  if is_good "$BF_OWNER" "$BF_MODE"; then
    DETECT_STATUS="PASS"
    log_ok "Detect Status: PASS"
  else
    DETECT_STATUS="FAIL"
    log_detected "Detect Status: FAIL"
    log_detected "Vulnerable: owner!=root or mode>600"
  fi

  log_info "owner: $BF_OWNER:$BF_GROUP"
  log_info "mode: $BF_MODE"
  log "============================================================"
}

# 2. 조치
remediate() {
  if [ "$DETECT_STATUS" != "FAIL" ]; then
    log_info "Not vulnerable. Remediation skipped."
    REMEDIATE_STATUS="PASS"
    AF_OWNER="$BF_OWNER"; AF_GROUP="$BF_GROUP"; AF_MODE="$BF_MODE"
    return 0
  fi

  # 인자 처리
  if [ "${1:-}" = "-y" ] || [ "${1:-}" = "--yes" ]; then
    DO_REMEDIATE="yes"
  elif [ "${1:-}" = "-n" ] || [ "${1:-}" = "--no" ]; then
    DO_REMEDIATE="no"
  else
    DO_REMEDIATE="ask"
  fi

  if [ "$DO_REMEDIATE" = "ask" ]; then
    read -rp "Proceed with remediation? (Y/n): " answer
    case "$answer" in
      [Yy]|"") DO_REMEDIATE="yes" ;;
      [Nn]) DO_REMEDIATE="no" ;;
      *) DO_REMEDIATE="no" ;;
    esac
  fi
  log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

  if [ "$DO_REMEDIATE" = "no" ]; then
    REMEDIATE_STATUS="SKIPPED"
    log_info "Remediation skipped by user request."
    AF_OWNER="$BF_OWNER"; AF_GROUP="$BF_GROUP"; AF_MODE="$BF_MODE"
    return 0
  fi

  log "======================== Remediate =========================="

  if [ ! -e "$TARGET_FILE" ]; then
    log_error "$TARGET_FILE not found. Cannot remediate."
    REMEDIATE_STATUS="FAIL"
    AF_OWNER="$BF_OWNER"; AF_GROUP="$BF_GROUP"; AF_MODE="$BF_MODE"
    return 0
  fi

  # 백업
  if ! backup "$TARGET_FILE"; then
    log_error "Backup failed. Cannot remediate safely."
    REMEDIATE_STATUS="FAIL"
    AF_OWNER="$BF_OWNER"; AF_GROUP="$BF_GROUP"; AF_MODE="$BF_MODE"
    return 0
  fi

  # 조치: owner root:root, mode 600
  if chown root:root "$TARGET_FILE" 2>/dev/null; then
    log_patched "chown root:root $TARGET_FILE"
  else
    log_error "chown failed: $TARGET_FILE"
  fi

  if chmod 600 "$TARGET_FILE" 2>/dev/null; then
    log_patched "chmod 600 $TARGET_FILE"
  else
    log_error "chmod failed: $TARGET_FILE"
  fi

  collect_stat "$TARGET_FILE" "AF"

  log "====================== Remediate Result ======================"
  if is_good "$AF_OWNER" "$AF_MODE"; then
    REMEDIATE_STATUS="PASS"
    log_ok "Remediate Status: PASS"
    log_ok "All required settings are applied."
  else
    REMEDIATE_STATUS="FAIL"
    log_detected "Remediate Status: FAIL"
    log_detected "System still vulnerable or errors occurred."
  fi
  log "============================================================="
}

# 3. JSON 생성
json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

to_json_array_top() {
  local n="$1"; shift
  local i=0
  printf '['
  for x in "$@"; do
    i=$((i+1))
    printf '"%s"' "$(json_escape "$x")"
    [ "$i" -ge "$n" ] && break
    if [ "$i" -lt "$n" ] && [ "$i" -lt "$#" ]; then
      printf ','
    fi
  done
  printf ']'
}

write_json() {
  local backup_top
  backup_top="$(to_json_array_top 10 "${BACKUP_FILES[@]}")"

  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["IA-5"],
  "check_target": "/etc/hosts file owner and permission",
  "discussion": "Good: /etc/hosts is owned by root and permission is 600 or more restrictive.\\nVulnerable: /etc/hosts owner is not root or permission is more permissive than 600, which may allow unauthorized modification of host resolution.",
  "check_content": "[Linux]\\n# ls -l /etc/hosts\\n- Owner must be root\\n- Permission must be 600 or lower",
  "fix_text": "[Linux]\\nStep 1) Backup /etc/hosts.\\nStep 2) Set owner to root and permission to 600.\\n- chown root:root /etc/hosts\\n- chmod 600 /etc/hosts",
  "payload": {
    "severity": "high",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": [],
    "TTP": [],
    "files_checked": ["/etc/hosts"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "owner": "$(json_escape "$BF_OWNER")",
      "group": "$(json_escape "$BF_GROUP")",
      "mode": "$(json_escape "$BF_MODE")"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "owner": "$(json_escape "$AF_OWNER")",
      "group": "$(json_escape "$AF_GROUP")",
      "mode": "$(json_escape "$AF_MODE")",
      "backup_files_top": $backup_top
    }
  ]
}
EOF
}

main() {
  init_path

  detect
  local initial="$DETECT_STATUS"

  remediate "$@"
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