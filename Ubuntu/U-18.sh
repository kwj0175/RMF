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
AF_HOSTS_DENY_EXISTS="no"
AF_ALL_ALL_CONFIGURED="no"
BACKUP_MADE="no"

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
    BACKUP_MADE="yes"
}

get_current_ssh_ip() {
    if [ -n "$SSH_CLIENT" ]; then
        echo "$SSH_CLIENT" | awk '{print $1}'
    elif [ -n "$SSH_CONNECTION" ]; then
        echo "$SSH_CONNECTION" | awk '{print $1}'
    else
        echo ""
    fi
}

check_hosts_deny() {
    local _exists_var="$1"
    local _configured_var="$2"

    if [ ! -f "$HOSTS_DENY" ]; then
        printf -v "$_exists_var" "no"
        printf -v "$_configured_var" "no"
        return
    fi

    printf -v "$_exists_var" "yes"

    if grep -qiE '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL' "$HOSTS_DENY"; then
        printf -v "$_configured_var" "yes"
    else
        printf -v "$_configured_var" "no"
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-18] Access IP and Port Restriction"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target files: $HOSTS_DENY"

    check_hosts_deny BF_HOSTS_DENY_EXISTS BF_ALL_ALL_CONFIGURED

    if [ "$BF_HOSTS_DENY_EXISTS" = "no" ]; then
        DETECT_STATUS="FAIL"
        log_detected "$HOSTS_DENY does not exist."
    elif [ "$BF_ALL_ALL_CONFIGURED" = "no" ]; then
        DETECT_STATUS="FAIL"
        log_detected "ALL:ALL rule is missing or commented out in $HOSTS_DENY."
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "TCP Wrapper default deny rule is NOT configured."
    else
        log_ok "Detect status: PASS"
        log_ok "TCP Wrapper (ALL:ALL in $HOSTS_DENY) is properly configured."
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

    if [ "$DO_REMEDIATE" = "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"
        return
    fi

    log "\n===================== Remediate Result ======================"

    # [자동 적용] hosts.deny에 ALL:ALL 추가
    if [ ! -f "$HOSTS_DENY" ]; then
        touch "$HOSTS_DENY"
    fi
    backup "$HOSTS_DENY"
    echo "ALL : ALL" >> "$HOSTS_DENY"
    log_patched "[Applied] Appended 'ALL : ALL' to $HOSTS_DENY"

    # 조치 후 재검증
    check_hosts_deny AF_HOSTS_DENY_EXISTS AF_ALL_ALL_CONFIGURED

    if [ "$AF_HOSTS_DENY_EXISTS" = "yes" ] && [ "$AF_ALL_ALL_CONFIGURED" = "yes" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "$HOSTS_DENY or ALL:ALL rule still not properly configured."
    fi

    # [수동 필요] hosts.allow 허용 IP 안내
    local CURRENT_IP
    CURRENT_IP=$(get_current_ssh_ip)
    log ""
    log_info "----------------------------------------------------------------"
    log_info "[Action Required] Configure $HOSTS_ALLOW manually:"
    log_info "  'ALL : ALL' has been applied to $HOSTS_DENY (deny by default)."
    log_info "  You must now add allowed hosts to $HOSTS_ALLOW to prevent lock-out."
    log_info "  Example entries:"
    if [ -n "$CURRENT_IP" ]; then
        log_info "    sshd : $CURRENT_IP   <- current SSH session IP (add this first!)"
    fi
    log_info "    sshd : 192.168.1.0/255.255.255.0   <- allow subnet"
    log_info "    ALL  : 10.0.0.1                    <- allow specific host for all services"
    log_info "  Apply with: vi $HOSTS_ALLOW"
    log_info "----------------------------------------------------------------"
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-17", "SC-7"],
    "check_target": "TCP Wrapper default deny rule (/etc/hosts.deny ALL:ALL)",
    "discussion": "Good: /etc/hosts.deny exists and contains 'ALL:ALL', with allowed hosts explicitly listed in /etc/hosts.allow.\\nVulnerable: /etc/hosts.deny does not exist or lacks the ALL:ALL rule, allowing unrestricted access from any host.",
    "check_content": "grep -iE 'ALL[[:space:]]*:[[:space:]]*ALL' /etc/hosts.deny",
    "fix_text": "[Auto-applied] Appended 'ALL : ALL' to /etc/hosts.deny\\n[Manual required] Add allowed hosts to /etc/hosts.allow before applying deny rule:\\n  sshd : <admin_ip>\\n  ALL  : <trusted_subnet>",
    "payload": {
        "severity": "high",
        "port": [],
        "service": ["tcp_wrappers"],
        "protocol": ["TCP"],
        "threat": ["Unauthorized Access", "Brute-force Attack"],
        "TTP": ["T1190", "T1078"],
        "files_checked": ["$HOSTS_DENY", "$HOSTS_ALLOW"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "hosts_deny_exists": "$BF_HOSTS_DENY_EXISTS",
            "all_all_configured": "$BF_ALL_ALL_CONFIGURED"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "hosts_deny_exists": "$AF_HOSTS_DENY_EXISTS",
            "all_all_configured": "$AF_ALL_ALL_CONFIGURED"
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

    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ "$BACKUP_MADE" = "yes" ]; then
        log_info "$BACKUP_DIR"
    fi
}

main
