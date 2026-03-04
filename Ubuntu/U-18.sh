#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-18.log"
JSON_FILE="$DIR/results/U-18.json"
BACKUP_DIR="$DIR/backup/U-18"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"

HOSTS_DENY="/etc/hosts.deny"
HOSTS_ALLOW="/etc/hosts.allow"

BF_HOSTS_DENY_EXISTS="no"
BF_ALL_ALL_CONFIGURED="no"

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
    
    if [ ! -f "$src" ]; then
        return
    fi

    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    local backup_path="$BACKUP_DIR/$name"

    cp -p -- "$src" "$backup_path"
    log_backup "$src -> $backup_path"
}

# 현재 접속 중인 관리자의 SSH IP 추출 (Lock-out 방지용)
get_current_ssh_ip() {
    if [ -n "$SSH_CLIENT" ]; then
        echo "$SSH_CLIENT" | awk '{print $1}'
    elif [ -n "$SSH_CONNECTION" ]; then
        echo "$SSH_CONNECTION" | awk '{print $1}'
    else
        echo ""
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-18] Access IP and Port Restriction"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target files: $HOSTS_DENY"

    # /etc/hosts.deny 파일 존재 여부 및 ALL:ALL 설정 확인
    if [ ! -f "$HOSTS_DENY" ]; then
        BF_HOSTS_DENY_EXISTS="no"
        DETECT_STATUS="FAIL"
        log_detected "$HOSTS_DENY does not exist."
    else
        BF_HOSTS_DENY_EXISTS="yes"
        # 주석이 아니면서 ALL:ALL 형태를 가진 라인이 있는지 정규식 검사
        if ! grep -qiE '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL' "$HOSTS_DENY"; then
            BF_ALL_ALL_CONFIGURED="no"
            DETECT_STATUS="FAIL"
            log_detected "ALL:ALL rule is missing or commented out in $HOSTS_DENY."
        else
            BF_ALL_ALL_CONFIGURED="yes"
        fi
    fi

    log "\n======================= Detect Result ======================="
    if [[ "$DETECT_STATUS" == "FAIL" ]]; then
        log_detected "Detect status: $DETECT_STATUS"
        log_detected "TCP Wrapper restriction is NOT properly configured."
    else
        log_ok "Detect status: $DETECT_STATUS"
        log_ok "TCP Wrapper (ALL:ALL in hosts.deny) is properly configured."
    fi
    log "=============================================================\n"
}

remediate() {
    if [ "$DETECT_STATUS" != "FAIL" ]; then
        REMEDIATE_STATUS="PASS"
        return
    fi

    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then
        DO_REMEDIATE="yes"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then
        DO_REMEDIATE="no"
    else
        read -rp "Proceed with remediation? (Y/n): " answer
        case "$answer" in
            [Yy]|"") DO_REMEDIATE="yes" ;;
            [Nn])    DO_REMEDIATE="no"  ;;
            *)       DO_REMEDIATE="no"  ;;
        esac
    fi

    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"
        return
    fi

    log "\n===================== Remediate Result ======================"
    
    # 1. 관리자 Lock-out 방지를 위해 현재 접속 IP를 hosts.allow에 등록
    CURRENT_IP=$(get_current_ssh_ip)
    if [ -n "$CURRENT_IP" ]; then
        if [ ! -f "$HOSTS_ALLOW" ]; then
            touch "$HOSTS_ALLOW"
        fi
        backup "$HOSTS_ALLOW"
        
        # 이미 등록되어 있지 않다면 추가
        if ! grep -q "$CURRENT_IP" "$HOSTS_ALLOW"; then
            echo "sshd : $CURRENT_IP" >> "$HOSTS_ALLOW"
            log_patched "Added current SSH IP ($CURRENT_IP) to $HOSTS_ALLOW to prevent lock-out."
        fi
    else
        log_error "Warning: Could not detect current SSH IP. If you proceed, you might be locked out!"
    fi

    # 2. hosts.deny 에 ALL:ALL 추가
    if [ ! -f "$HOSTS_DENY" ]; then
        touch "$HOSTS_DENY"
    fi
    backup "$HOSTS_DENY"
    
    echo "ALL : ALL" >> "$HOSTS_DENY"
    log_patched "Appended 'ALL : ALL' to $HOSTS_DENY"

    # TCP Wrapper는 데몬 재시작 없이 즉시 반영됨
    REMEDIATE_STATUS="PASS"
    log_ok "Remediate status: $REMEDIATE_STATUS"
    log_ok "TCP Wrapper default deny rule has been applied."
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6", "SI-7"],
    "check_target": "Access IP and Port Restriction",
    "discussion": "Configure TCP wrappers to restrict unauthorized network access.",
    "check_content": "Check if ALL:ALL is configured in /etc/hosts.deny",
    "fix_text": "Add ALL:ALL to /etc/hosts.deny and configure allowed IPs in /etc/hosts.allow",
    "payload": {
        "severity": "high",
        "port": [],
        "service": ["tcp_wrappers"],
        "protocol": ["TCP"],
        "threat": ["Unauthorized Access", "Brute-force"],
        "TTP": ["Initial Access"],
        "files_checked": ["$HOSTS_DENY"]
    },
    "results": [
        {
        "phase": "detect",
        "status": "$DETECT_STATUS",
        "BF_hosts_deny_exists": "$BF_HOSTS_DENY_EXISTS",
        "BF_all_all_configured": "$BF_ALL_ALL_CONFIGURED"
        },
        {
        "phase": "remediate",
        "status": "$REMEDIATE_STATUS"
        }
    ]
}
EOF
}

main() {
    init_path
    detect
    remediate
    write_json
    
    echo ""
    log_info "Execution Completed."
    log_info "Log Path    : $LOG_FILE"
    log_info "JSON Path   : $JSON_FILE"
    log_info "Backup Path : $BACKUP_DIR/"
}

main
