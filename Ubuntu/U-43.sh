#!/bin/bash
# U-43: 로그의 정기적 검토 및 보고 — 관리자 확인 필요 (자동 탐지 불가)

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_FILE="$DIR/logs/U-43.log"
JSON_FILE="$DIR/results/U-43.json"

DETECT_STATUS="N/A"
REMEDIATE_STATUS="N/A"

# 참고용: 주요 로그 파일 존재 여부
LOG_UTMP="no"
LOG_WTMP="no"
LOG_BTMP="no"
LOG_SULOG="no"
LOG_XFERLOG="no"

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

# ==============================================================================

detect() {
    log "============================================================="
    log "\t\t[U-43] Regular Log Review and Reporting"
    log "============================================================="
    log_info "Time: $TS"
    log_info "This item requires administrator judgment and cannot be automatically assessed."

    # 참고용 로그 파일 존재 여부 확인
    log "\n====================== Log File Status ======================"
    local log_paths=(
        "/var/run/utmp"   "/var/log/wtmp"   "/var/log/btmp"
        "/var/log/sulog"  "/var/log/xferlog"
    )
    local log_vars=("LOG_UTMP" "LOG_WTMP" "LOG_BTMP" "LOG_SULOG" "LOG_XFERLOG")

    for i in "${!log_paths[@]}"; do
        local path="${log_paths[$i]}"
        local var="${log_vars[$i]}"
        if [ -e "$path" ]; then
            eval "$var=yes"
            log_ok "Found : $path"
        else
            log_info "Not found: $path"
        fi
    done

    log "\n================== Administrator Checklist =================="
    log_info "[Step 1] Establish a periodic log review and analysis cycle:"
    log_info "  1. Review utmp/wtmp/btmp logs:"
    log_info "       last          # last login history"
    log_info "       lastb         # failed login attempts"
    log_info "       who /var/log/wtmp"
    log_info "     - Check last login time, source IP, and failed login history"
    log_info "     - Detect account hijacking or system intrusion attempts"
    log_info "  2. Review sulog (/var/log/sulog or /var/log/auth.log):"
    log_info "       grep 'su' /var/log/auth.log"
    log_info "     - Verify only authorized accounts use 'su' for privilege escalation"
    log_info "  3. Review xferlog (/var/log/xferlog or /var/log/vsftpd.log):"
    log_info "     - Check for unauthorized FTP access"
    log_info "[Step 2] Write a log analysis result report."
    log_info "[Step 3] Establish a reporting chain for log analysis results."

    log "\n======================= Detect Result ======================="
    log_detected "Detect status: N/A"
    log_detected "This item requires periodic manual review by an administrator."
    log_detected "Refer to the checklist above and verify compliance manually."
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AU-6", "AU-7"],
    "check_target": "Regular review and reporting of system/security logs",
    "discussion": "This item cannot be automatically assessed. It requires the administrator to establish and follow a periodic log review and reporting process.",
    "check_content": "last / lastb  (utmp, wtmp, btmp)\\ngrep 'su' /var/log/auth.log  (sulog)\\ncat /var/log/xferlog  (xferlog / vsftpd.log)",
    "fix_text": "Step 1) Establish periodic log review cycle:\\n  1. Review utmp/wtmp/btmp: last login time, source IP, failed login history\\n  2. Review sulog: verify only authorized accounts use 'su'\\n  3. Review xferlog: check for unauthorized FTP access\\nStep 2) Write a log analysis result report.\\nStep 3) Establish a reporting chain for log analysis results.",
    "payload": {
        "severity": "high",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["Undetected intrusion due to lack of log monitoring and review"],
        "TTP": ["T1562.002"],
        "files_checked": [
            "/var/run/utmp",
            "/var/log/wtmp",
            "/var/log/btmp",
            "/var/log/sulog",
            "/var/log/xferlog"
        ]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "log_utmp": "$LOG_UTMP",
            "log_wtmp": "$LOG_WTMP",
            "log_btmp": "$LOG_BTMP",
            "log_sulog": "$LOG_SULOG",
            "log_xferlog": "$LOG_XFERLOG"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "log_utmp": "$LOG_UTMP",
            "log_wtmp": "$LOG_WTMP",
            "log_btmp": "$LOG_BTMP",
            "log_sulog": "$LOG_SULOG",
            "log_xferlog": "$LOG_XFERLOG"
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
