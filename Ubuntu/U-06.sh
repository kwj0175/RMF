#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         # 점검 실행 날짜 및 시각 (KST)
DIR="$(cd "$(dirname "$0")" && pwd)"        # 점검 스크립트가 위치한 경로

LOG_FILE="$DIR/logs/U-06.log"
JSON_FILE="$DIR/results/U-06.json"
BACKUP_DIR="$DIR/backup/U-06"

# 결과 상태
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
DO_REMEDIATE="ask"

# 탐지/조치 데이터
FOUND_COUNT_BF=0
FOUND_COUNT_AF=0
DELETED_COUNT=0
CHOWNED_COUNT=0

BF_ITEMS=()
AF_ITEMS=()
BACKUP_FILES=()

bf_top="[]"
af_top="[]"
backup_top="[]"

# 제외 경로
EXCLUDE_DIRS=(
  "/proc"
  "/sys"
  "/run"
  "/dev"
  "/tmp"
  "/var/tmp"
  "/dev/shm"
  "/run/user/*/gvfs"
  "$DIR/logs"
  "$DIR/results"
  "$DIR/backup"
)



# 로그 및 결과 디렉터리가 없으면 생성
init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
}

# 로그 함수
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

  if [ -e "$src" ] || [ -L "$src" ]; then
    cp -a -- "$src" "$BACKUP_FILE"
    BACKUP_FILES+=("$BACKUP_FILE")
    log_backup "$src -> $BACKUP_FILE"
  else
    log_backup "$src no backup"
  fi
}

top_n_join() {
  local n="$1"; shift
  local i=0
  for x in "$@"; do
    i=$((i+1))
    printf '%s\n' "$x"
    [ "$i" -ge "$n" ] && break
  done
}

# find 실행
# 제외 경로 설정:
# - /proc, /sys, /run, /dev : 커널/가상 파일시스템 (삭제·수정 불가)
# - /tmp, /var/tmp, /dev/shm : 임시 파일·공유메모리 영역 (비영속적)
# - /run/user/*/gvfs : 사용자 세션 가상 마운트
# -regex 옵션을 사용하여 제외 경로 처리.

# 1. 탐지
detect_core() {
  local -n OUT_ITEMS=$1
  OUT_ITEMS=()

  local tmp
  tmp="$(mktemp)" || return 1

find / -xdev \
  \( -path /proc -o -path /sys -o -path /run -o -path /dev -o -path /tmp -o -path /var/tmp -o -path /dev/shm -o -path '/run/user/*/gvfs' -o -path "$DIR/logs" -o -path "$DIR/results" -o -path "$DIR/backup" \) -prune -o \
  \( -nouser -o -nogroup \) -print 2>/dev/null | sort > "$tmp" || true

  while IFS= read -r p; do
    [ -n "$p" ] || continue
    OUT_ITEMS+=("$p")
  done < "$tmp"

  rm -f "$tmp"
  return 0
}

detect() {
  BF_ITEMS=()
  detect_core BF_ITEMS

  FOUND_COUNT_BF="${#BF_ITEMS[@]}"

  log "============================================================"
  log "      [U-06] File and Directory Ownership Setting"
  log "============================================================"
  log_info "assessment time: $TS"
  log_info "assessment files: / (find -nouser -o -nogroup)"
  log "============================================================"

  log "======================= Detect Result ======================="
  if [ "$FOUND_COUNT_BF" -gt 0 ]; then
    DETECT_STATUS="FAIL"
    log_detected "Detect Status: FAIL"
    log_detected "Unowned/ungrouped items found: $FOUND_COUNT_BF"
    log_info "Evidence (top):"
    while IFS= read -r line; do
      # 퍼미션/uid/gid 함께 보여주기(가능하면)
      if [ -e "$line" ] || [ -L "$line" ]; then
        local st
        st="$(stat -c '%A %u %g' -- "$line" 2>/dev/null || echo "---------- ? ?")"
        log "  - $st $line"
      else
        log "  - (missing now) $line"
      fi
    done < <(top_n_join 10 "${BF_ITEMS[@]}")
  else
    DETECT_STATUS="PASS"
    log_ok "Detect Status: PASS"
    log_ok "No unowned/ungrouped items."
  fi
  log "============================================================"

  bf_top="$(to_json_array_top 10 "${BF_ITEMS[@]}")"
}

# 2. 수정
remediate() {
  DELETED_COUNT=0
  CHOWNED_COUNT=0

  if [ "$DETECT_STATUS" != "FAIL" ]; then
    log_info "Not vulnerable. Remediation skipped."
    REMEDIATE_STATUS="PASS"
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
    log_info "Remediation skipped by user request."
    REMEDIATE_STATUS="SKIPPED"
    return 0
  fi

  log "======================== Remediate =========================="
  for p in "${BF_ITEMS[@]}"; do
    [ -n "$p" ] || continue

    # 존재 확인(중간에 사라졌으면 스킵)
    if [ ! -e "$p" ] && [ ! -L "$p" ]; then
      log_info "Skip (not exists): $p"
      continue
    fi

    # 백업
    if ! backup "$p"; then
      log_error "Backup failed, skip: $p"
      continue
    fi

    # 파일/링크는 삭제
    if [ -f "$p" ] || [ -L "$p" ]; then
      if rm -f -- "$p" 2>/dev/null; then
        DELETED_COUNT=$((DELETED_COUNT+1))
        log_patched "Deleted: $p"
      else
        log_error "Delete failed: $p"
      fi
      continue
    fi

    # 디렉터리
    if [ -d "$p" ]; then
      if rmdir --ignore-fail-on-non-empty -- "$p" 2>/dev/null; then
        DELETED_COUNT=$((DELETED_COUNT+1))
        log_patched "Removed empty dir: $p"
      else
        if chown -R root:root -- "$p" 2>/dev/null; then
          CHOWNED_COUNT=$((CHOWNED_COUNT+1))
          log_patched "Chowned root:root: $p"
        else
          log_error "Chown failed: $p"
        fi
      fi
      continue
    fi

    log_info "Skip (unsupported type): $p"
  done

  # 조치 후 재탐지
  AF_ITEMS=()
  detect_core AF_ITEMS
  FOUND_COUNT_AF="${#AF_ITEMS[@]}"

  log "====================== Remediate Result ======================"
  if [ "$FOUND_COUNT_AF" -eq 0 ]; then
    REMEDIATE_STATUS="PASS"
    log_ok "Remediate Status: PASS"
    log_ok "All unowned/ungrouped items are handled."
  else
    REMEDIATE_STATUS="FAIL"
    log_detected "Remediate Status: FAIL"
    log_detected "Remaining unowned/ungrouped items: $FOUND_COUNT_AF"
    log_info "Evidence (top):"
    while IFS= read -r line; do
      log "  - $line"
    done < <(top_n_join 10 "${AF_ITEMS[@]}")
  fi
  log "============================================================="

  af_top="$(to_json_array_top 10 "${AF_ITEMS[@]}")"
  backup_top="$(to_json_array_top 10 "${BACKUP_FILES[@]}")"
}



# 3. JSON 생성
json_escape() {
  # JSON string escape
  printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

to_json_array_top() {
  local n="$1"; shift
  local i=0
  printf '['
  for x in "$@"; do
    i=$((i+1))
    printf '"%s"' "$(json_escape "$x")"
    [ "$i" -ge "$n" ] && break
    # 다음 요소가 더 있으면 콤마
    if [ "$i" -lt "$n" ] && [ "$i" -lt "$#" ]; then
      printf ','
    fi
  done
  printf ']'
}

write_json(){
    cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["IA-2", "AC-6"],
  "check_target": "File and Directory Ownership Setting",
  "discussion": "Good: No files or directories exist without a valid owner or group.\\nVulnerable: Files or directories exist with no valid owner (nouser) or group (nogroup), which may be abused for unauthorized access or persistence.",
  "check_content": "[Linux]\\n# find / -xdev ( -nouser -o -nogroup ) -print\\n(Exclude virtual/volatile filesystems such as /proc, /sys, /run, /dev, /tmp, /var/tmp, /dev/shm, and script working directories.)",
  "fix_text": "[Linux]\\nStep 1) Backup detected items.\\nStep 2) Remove unnecessary orphaned files/directories.\\n- rm -f <file>\\n- rmdir <empty_dir>\\nStep 3) If directory must remain, assign proper owner/group.\\n- chown -R root:root <dir>",
  "payload": {
    "severity": "high",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": [],
    "TTP": [],
    "files_checked": ["/"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "found_count": $FOUND_COUNT_BF,
      "items_top": $bf_top
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "deleted_count": $DELETED_COUNT,
      "modified_count": $CHOWNED_COUNT,
      "remaining_count": $FOUND_COUNT_AF,
      "remaining_items_top": $af_top,
      "backup_files_top": $backup_top
    }
  ]
}
EOF
}

main() {
  init_path

  detect
  INITIAL_DETECT_STATUS="$DETECT_STATUS"

  remediate "$@"

  write_json

  if [ "$INITIAL_DETECT_STATUS" = "FAIL" ]; then
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    for f in "${BACKUP_FILES[@]}"; do
      log_info "$f"
    done
    log_info "Exit."
  fi
}

main "$@"
