#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"

LOG_FILE="$DIR/logs/U-07.log"
JSON_FILE="$DIR/results/U-07.json"
BACKUP_DIR="$DIR/backup/U-07"

TARGET_FILE="/etc/passwd"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
DO_REMEDIATE="ask"

# BF/AF 값
BF_OWNER=""
BF_GROUP=""
BF_MODE=""
AF_OWNER=""
AF_GROUP=""
AF_MODE=""

BACKUP_FILES=()

# 공통 함수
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
  local ts base ext name
  ts="$(date '+%Y%m%d_%H%M%S')"
  base="$(basename "$src")"
  ext="${base##*.}"
  # 확장자 없을 때도 처리
  if [ "$ext" = "$base" ]; then
    name="${base}.${ts}.bak"
  else
    name="${base}.${ext}.${ts}.bak"
  fi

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

# 점검 로직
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

is_vulnerable() {
    # 기준: owner=root AND mode <= 644 이면 양호
    # mode 숫자 비교: 600/644/640 등은 OK, 664/666/777 등은 FAIL
    [ "$1" = "root" ] && [ "${2:-999}" -le 644 ]
}

# 1. 점검
detect() {
    log "============================================================"
    log "      [U-07] /etc/passwd owner and permission"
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

    if is_vulnerable "$BF_OWNER" "$BF_MODE"; then
        DETECT_STATUS="PASS"
        log_ok "Detect Status: PASS"
    else
        DETECT_STATUS="FAIL"
        log_detected "Detect Status: FAIL"
        log_detected "Vulnerable: owner!=root or mode>644"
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
    # AF는 BF로 채움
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
    # AF는 BF로
    AF_OWNER="$BF_OWNER"; AF_GROUP="$BF_GROUP"; AF_MODE="$BF_MODE"
    return 0
  fi

  log "======================== Remediate =========================="

  # 백업
  if ! backup "$TARGET_FILE"; then
    log_error "Backup failed. Cannot remediate safely."
    REMEDIATE_STATUS="FAIL"
    # AF는 BF로
    AF_OWNER="$BF_OWNER"; AF_GROUP="$BF_GROUP"; AF_MODE="$BF_MODE"
    return 0
  fi

  # 조치: owner root:root, mode 644
  if chown root:root "$TARGET_FILE" 2>/dev/null; then
    log_patched "chown root:root $TARGET_FILE"
  else
    log_error "chown failed: $TARGET_FILE"
  fi

  if chmod 644 "$TARGET_FILE" 2>/dev/null; then
    log_patched "chmod 644 $TARGET_FILE"
  else
    log_error "chmod failed: $TARGET_FILE"
  fi

  # 재점검(AF)
  collect_stat "$TARGET_FILE" "AF"

  log "====================== Remediate Result ======================"
  if is_vulnerable "$AF_OWNER" "$AF_MODE"; then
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

write_json() {
  cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["IA-5"],
  "check_target": "/etc/passwd file owner and permission",
  "discussion": "Good: /etc/passwd is owned by root and permission is 644 or more restrictive.\\nVulnerable: /etc/passwd owner is not root or permission is more permissive than 644, allowing unauthorized modification and privilege escalation.",
  "check_content": "[Linux]\\n# ls -l /etc/passwd\\n- Owner must be root\\n- Permission must be 644 or lower",
  "fix_text": "[Linux]\\nStep 1) Backup /etc/passwd.\\nStep 2) Set owner to root and permission to 644.\\n- chown root:root /etc/passwd\\n- chmod 644 /etc/passwd",
  "payload": {
    "severity": "high",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": [],
    "TTP": [],
    "files_checked": ["/etc/passwd"]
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
      "backup_files_top": [
$(for f in "${BACKUP_FILES[@]}"; do printf '        "%s",\n' "$(json_escape "$f")"; done | sed '$s/,$//')
      ]
    }
  ]
}
EOF
}

main() {
    init_path

    detect
    remediate "$@"
    write_json

      if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_info "$LOG_FILE"
        log_info "$JSON_FILE"
        for f in "${BACKUP_FILES[@]}"; do
            log_info "$f"
        done
        log_info "Exit."
    fi
}

main "$@"