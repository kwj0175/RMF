#!/bin/bash

# 1. 환경 설정 및 변수 초기화
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-48.log"
JSON_FILE="$DIR/results/U-48.json"
BACKUP_DIR="$DIR/backup/U-48"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="PASS"
CURRENT_MIN_DAYS=""
BACKUP_FILE=""

init_path() { mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"; }

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }
log_info() { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
log_ok() { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_backup() { echo -e "\033[37m[BACKUP] $*\033[0m"; log_file "[BACKUP] $*"; }
log_patched() { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup() {
    local src="$1"
    local ts=$(date '+%Y%m%d_%H%M%S')
    local base="$(basename "$src")"
    local name="${base}.${ts}.bak"
    if [ -f "$src" ]; then
        BACKUP_FILE="$BACKUP_DIR/$name"
        cp -p -- "$src" "$BACKUP_FILE"
        log_backup "$src -> $name"
    fi
}

# 4. 점검 함수 (피드백 반영: [OK], [DETECTED] 접두사 사용)
detect() {
    log "============================================================="
    log "\t\t[U-48] Password Minimum Age Policy"
    log "============================================================="
    log_info "$TS"
    log_info "assessment file: /etc/login.defs"

    # PASS_MIN_DAYS 설정값 추출 (주석 제외)
    CURRENT_MIN_DAYS=$(grep "^PASS_MIN_DAYS" /etc/login.defs | awk '{print $2}')

    # 판단 로직: 설정이 없거나 1 미만이면 취약
    if [ -z "$CURRENT_MIN_DAYS" ] || [ "$CURRENT_MIN_DAYS" -lt 1 ]; then
        DETECT_STATUS="FAIL"
    fi

    log "====================== Detect Result ========================="
    if [ "$DETECT_STATUS" == "FAIL" ]; then
        log_detected "Detect Status: FAIL"
        log_detected "PASS_MIN_DAYS: ${CURRENT_MIN_DAYS:-Not Set} (Vulnerable)"
    else
        log_ok "Detect Status: PASS"
        log_ok "PASS_MIN_DAYS: $CURRENT_MIN_DAYS (OK)"
    fi
    log "=============================================================\n"
}

# 5. 조치 함수 (1일 이상으로 수정)
remediate() {
    if [[ "$DETECT_STATUS" != "FAIL" ]]; then
        log_info "Not vulnerable. Remediation skipped."
        return
    fi

    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then answer="y"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then answer="n"
    else
        printf "Proceed with remediation? (Y/n): "
        read answer < /dev/tty
    fi
    case "$answer" in [Yy]|"") ;; *) log_info "Remediation skipped."; REMEDIATE_STATUS="SKIPPED"; return ;; esac

    log_info "Starting remediation..."
    backup "/etc/login.defs"

    # 설정 수정: 기존 값이 있으면 변경, 없으면 추가
    if grep -q "^PASS_MIN_DAYS" /etc/login.defs; then
        sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/' /etc/login.defs
    else
        echo "PASS_MIN_DAYS   1" >> /etc/login.defs
    fi
    log_patched "Set PASS_MIN_DAYS to 1 in /etc/login.defs"

    log "\n====================== Remediate Result ======================"
    log_ok "Remediate Status: PASS"
    log_ok "PASS_MIN_DAYS: 1"
    log "=============================================================\n"
}

# 6. JSON 작성 (상세 results 포함)
write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6"],
    "check_target": "Setting the minimum password usage period",
    "discussion": "Good: The minimum password usage period is set for at least 1 day. \nVulnerability: The password minimum usage period is not set",
    "check_content": "cat /etc/login.defs \nPASS_MIN_DAYS 1",
    "fix_text": "Step 1) Open the "/etc/login.defs" file using the vi editor \nStep 2) Modification or new insertion as below \n(Before revision) PASS_MIN_DAYS \n(After modification) PASS_MIN_DAYS 1 (Unit: day)",
    "payload": {
        "severity": "low",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": [],
        "TTP": [],
        "files_checked": ["/etc/login.defs"]
    },
    "results": [
    { 
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "current_pass_min_days": "$CURRENT_MIN_DAYS"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "patched_pass_min_days": "1"
    }
  ]
}
EOF
    # 자물쇠 방지를 위한 권한 설정
    chmod 644 "$JSON_FILE"
}

main() {
    if [ "$EUID" -ne 0 ]; then echo "Error: Please run as root (sudo)."; exit 1; fi
    init_path
    detect
    remediate
    write_json
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    [ -n "$BACKUP_FILE" ] && log_info "$BACKUP_FILE"
}

main