#!/bin/bash
# U-49: 불필요 계정 제거 — 탐지 전용 (계정 삭제는 관리자 확인 필요)

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_FILE="$DIR/logs/U-49.log"
JSON_FILE="$DIR/results/U-49.json"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="N/A"

BF_DEFAULT_ACCOUNTS="[]"
BF_UNUSED_ACCOUNTS="[]"

# ==============================================================================

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")"
    if [ "$(id -u)" -ne 0 ]; then
        log_error "Root privileges are required."
        exit 1
    fi
}

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log()          { echo -e "$*"; log_file "$*"; }
log_info()     { echo -e "\033[37m[INFO] $*\033[0m";           log_file "[INFO] $*"; }
log_ok()       { echo -e "\033[32m\033[1m[OK] $*\033[0m";      log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_error()    { echo -e "\033[31m\033[1m[ERROR] $*\033[0m";   log_file "[ERROR] $*"; }

# 문자열 배열을 JSON 배열로 변환
to_json_array() {
    local items=("$@")
    if [ ${#items[@]} -eq 0 ]; then echo "[]"; return; fi
    local json="["
    local first=true
    for item in "${items[@]}"; do
        if [ "$first" = true ]; then
            json="${json}\"${item}\""
            first=false
        else
            json="${json}, \"${item}\""
        fi
    done
    echo "${json}]"
}

# ==============================================================================

detect() {
    log "============================================================="
    log "\t\t[U-49] Unnecessary Account Detection"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Files: /etc/passwd, /var/log/lastlog"

    # Step 1: 기본 불필요 계정 탐지 (lp, uucp, nuucp)
    local default_accounts=()
    while IFS= read -r acct; do
        [ -n "$acct" ] && default_accounts+=("$acct")
    done < <(grep -E "^(lp|uucp|nuucp):" /etc/passwd | cut -d: -f1)

    BF_DEFAULT_ACCOUNTS=$(to_json_array "${default_accounts[@]}")

    if [ ${#default_accounts[@]} -gt 0 ]; then
        DETECT_STATUS="FAIL"
        for acct in "${default_accounts[@]}"; do
            log_detected "Default unnecessary account found: $acct"
        done
    else
        log_ok "No default unnecessary accounts found (lp, uucp, nuucp)."
    fi

    # Step 2: 장기 미사용 계정 탐지 (60일 이상 미접속) — 일반 사용자(UID 1000~65533)만 대상
    # 현재 로그인 중인 계정은 제외 (lastlog가 갱신 안 되는 환경 오탐 방지)
    local logged_in_users
    logged_in_users=$(who | awk '{print $1}' | sort -u)

    local unused_accounts=()
    if command -v lastlog >/dev/null 2>&1; then
        while IFS= read -r line; do
            local acct uid
            acct=$(echo "$line" | awk '{print $1}')
            [ -z "$acct" ] && continue
            uid=$(id -u "$acct" 2>/dev/null) || continue
            [ "$uid" -lt 1000 ] && continue
            [ "$uid" -ge 65534 ] && continue
            echo "$logged_in_users" | grep -qx "$acct" && continue
            unused_accounts+=("$acct")
        done < <(lastlog -b 60 2>/dev/null | tail -n +2)
    fi

    BF_UNUSED_ACCOUNTS=$(to_json_array "${unused_accounts[@]}")

    if [ ${#unused_accounts[@]} -gt 0 ]; then
        DETECT_STATUS="FAIL"
        for acct in "${unused_accounts[@]}"; do
            log_detected "No login for 60+ days: $acct"
        done
    else
        log_ok "No accounts with 60+ day login inactivity detected."
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        [ ${#default_accounts[@]} -gt 0 ] && log_detected "Unnecessary default accounts: ${default_accounts[*]}"
        [ ${#unused_accounts[@]} -gt 0 ]  && log_detected "Accounts inactive for 60+ days: ${unused_accounts[*]}"
        log_info "Manual action required: review and remove/lock unnecessary accounts."
        log_info "  userdel <account>  or  usermod -L <account>"
    else
        log_ok "Detect status: PASS"
        log_ok "No unnecessary or inactive accounts found."
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-2"],
    "check_target": "Unnecessary default accounts (lp, uucp, nuucp) and long-term unused accounts",
    "discussion": "Good: No unnecessary default accounts exist and no accounts inactive for 60+ days.\\nVulnerable: Default unnecessary accounts (lp, uucp, nuucp) exist, or regular user accounts have not logged in for 60+ days.",
    "check_content": "grep -E '^(lp|uucp|nuucp):' /etc/passwd\\nlastlog -b 60",
    "fix_text": "Step 1) Identify unnecessary accounts:\\n  grep -E '^(lp|uucp|nuucp):' /etc/passwd\\nStep 2) Remove or lock the account:\\n  userdel <account>   # remove\\n  usermod -L <account>  # lock\\nStep 3) Review accounts inactive for 60+ days and disable if no longer needed:\\n  lastlog -b 60",
    "payload": {
        "severity": "low",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["Unauthorized access via dormant or default accounts"],
        "TTP": ["T1078"],
        "files_checked": ["/etc/passwd", "/var/log/lastlog"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "default_accounts_found": $BF_DEFAULT_ACCOUNTS,
            "long_term_unused_accounts": $BF_UNUSED_ACCOUNTS
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "note": "Manual deletion required after business impact analysis."
        }
    ]
}
EOF
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
}

main() {
    init_path
    detect
    write_json
}

main
