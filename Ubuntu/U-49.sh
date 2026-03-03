#!/bin/bash

# 1. 환경 설정 및 변수 초기화
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_FILE="$DIR/logs/U-49.log"
JSON_FILE="$DIR/results/U-49.json"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="SKIPPED" # 삭제 기능 제외
UNUSED_ACCOUNTS=""
DEFAULT_ACCOUNTS_FOUND=""

init_path() { mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" ; }

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }
log_info() { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
log_ok() { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }

# 4. 점검 함수 (U-49 탐지 로직)
detect() {
    log "============================================================="
    log "\t\t[U-49] Unused Account Detection"
    log "============================================================="
    log_info "$TS"
    log_info "assessment file: /etc/passwd, /var/log/lastlog"

    # Step 1: 기본 불필요 계정 탐지 (lp, uucp, nuucp 등)
    DEFAULT_ACCOUNTS_FOUND=$(egrep "lp|uucp|nuucp" /etc/passwd | cut -d: -f1 | tr '\n' ',' | sed 's/,$//')
    
    if [ -n "$DEFAULT_ACCOUNTS_FOUND" ]; then
        DETECT_STATUS="FAIL"
    fi

    # Step 2: 장기 미사용 계정 탐지 (예: 90일 이상 미접속)
    # lastlog 명령어를 사용하여 접속 기록이 없는 계정 추출
    UNUSED_ACCOUNTS=$(lastlog -b 90 | grep -v "Username" | awk '{print $1}' | tr '\n' ',' | sed 's/,$//')

    log "====================== Detect Result ========================="
    if [ "$DETECT_STATUS" == "FAIL" ]; then
        log_detected "Detect Status: FAIL"
        log_detected "default_accounts_found: $DEFAULT_ACCOUNTS_FOUND"
    else
        log_ok "Detect Status: PASS"
        log_ok "default_accounts_found: none"
    fi
    log_info "potentially_unused_accounts(90days): ${UNUSED_ACCOUNTS:-none}"
    log "=============================================================\n"
}

# 6. JSON 작성 (U-10 스타일의 상세 결과 포함)
write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["SI-2"],
    "check_target": "Remove unnecessary accounts",
    "discussion": "Good: Unnecessary accounts do not exist. \nVulnerability: Unnecessary accounts exist.",
    "check_content": "Review currently registered accounts and remove unnecessary ones.",
    “fix_text”: “Step 1) Check for unused and suspicious accounts \n\”passwd\” file structure: see Appendix) \n#cat /etc/passwd \nStep 2) Check unused Default accounts \n(Examples of the existence of lp, uucp, and nuucp accounts) \n#cat /etc/passwd | egrep \”lp|uucp|nuucp\””,
    “payload”: {
        "severity": "low",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["Unauthorized Access", "Brute Force Attack", "Privilege Escalation"],
        "TTP": ["T1078"],
        "files_checked": ["/etc/passwd"]
    },
    "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "default_accounts_found": "$DEFAULT_ACCOUNTS_FOUND",
      "long_term_unused_accounts": "$UNUSED_ACCOUNTS"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "note": "Manual deletion recommended after business impact analysis"
    }
  ]
}
EOF
    # 자물쇠 문제 방지를 위한 권한 설정
    chmod 644 "$JSON_FILE"
}

main() {
    if [ "$EUID" -ne 0 ]; then echo "Error: Please run as root (sudo)."; exit 1; fi
    init_path
    detect
    write_json
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
}

main