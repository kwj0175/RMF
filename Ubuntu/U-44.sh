#!/bin/bash
# U-44: root 이외의 UID가 '0' 금지

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-44.log"
JSON_FILE="$DIR/results/U-44.json"
BACKUP_DIR="$DIR/backup/U-44"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

declare -a VULN_USERS=()
BF_VULN_USERS="[]"
AF_VULN_USERS="[]"

# ==============================================================================

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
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
log_backup()   { echo -e "\033[37m[BACKUP] $*\033[0m";         log_file "[BACKUP] $*"; }
log_patched()  { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup() {
    local src="$1"
    if [ ! -e "$src" ]; then
        return
    fi

    local ts base name backup_path
    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    backup_path="$BACKUP_DIR/$name"

    cp -p -- "$src" "$backup_path"
    log_backup "$src -> $backup_path"
    BACKUP_MADE="yes"
}

# ==============================================================================
# /etc/passwd에서 UID=0인 비root 계정 탐지
# 인자: _users_var _json_var
# ==============================================================================

check_uid0_users() {
    local -n _users="$1"
    local -n _json="$2"

    _users=()
    local json="[" first=true

    while IFS=: read -r username _ uid _; do
        if [ "$uid" -eq 0 ] 2>/dev/null && [ "$username" != "root" ]; then
            _users+=("$username")
            if [ "$first" = true ]; then
                json="${json}\"${username}\""
                first=false
            else
                json="${json}, \"${username}\""
            fi
        fi
    done < /etc/passwd

    _json="${json}]"
}

# ==============================================================================

detect() {
    log "============================================================="
    log "\t\t[U-44] Prohibit UID 0 for Non-Root Account"
    log "============================================================="
    log_info "Time: $TS"
    log_info "File: /etc/passwd"

    check_uid0_users VULN_USERS BF_VULN_USERS

    log "\n======================= Detect Result ======================="
    if [ ${#VULN_USERS[@]} -gt 0 ]; then
        DETECT_STATUS="FAIL"
        log_detected "Detect status: FAIL"
        for user in "${VULN_USERS[@]}"; do
            log_detected "Non-root account with UID 0: $user"
        done
    else
        DETECT_STATUS="PASS"
        log_ok "Detect status: PASS"
        log_ok "No non-root accounts with UID 0 found."
    fi
    log "=============================================================\n"
}

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        AF_VULN_USERS="[]"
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
        AF_VULN_USERS="$BF_VULN_USERS"
        return
    fi

    log "\n===================== Remediate Result ======================"

    backup "/etc/passwd"

    # 새 UID: 현재 최대 일반 UID + 1부터 순차 할당
    local max_uid
    max_uid=$(awk -F: '$3 >= 1000 {print $3}' /etc/passwd | sort -nr | head -n1)
    [ -z "$max_uid" ] && max_uid=999
    local new_uid=$((max_uid + 1))

    local fail_count=0

    for user in "${VULN_USERS[@]}"; do
        log_info "Remediating: $user (UID 0 → $new_uid)"

        # Step 1: /etc/passwd 직접 수정 (실행 중 프로세스 충돌 방지용 선행 작업)
        sed -i "s/^${user}:x:0:/${user}:x:${new_uid}:/" /etc/passwd

        local check_uid
        check_uid=$(grep "^${user}:" /etc/passwd | cut -d: -f3)

        if [ "$check_uid" -eq "$new_uid" ] 2>/dev/null; then
            log_patched "UID updated to $new_uid in /etc/passwd: $user"

            # Step 2: usermod으로 계정 설정 최종화
            usermod -u "$new_uid" "$user" 2>/dev/null || true

            # Step 3: 홈 디렉토리 소유권 갱신
            local home_dir
            home_dir=$(getent passwd "$user" | cut -d: -f6)
            if [ -n "$home_dir" ] && [ "$home_dir" != "/root" ] && \
               [ -d "$home_dir" ] && [ "$home_dir" != "/" ]; then
                chown -R "$new_uid" "$home_dir"
                log_patched "Updated home directory ownership: $home_dir"
            fi

            ((new_uid++))
        else
            log_error "Failed to update UID for: $user"
            ((fail_count++))
        fi
    done

    log_info "NOTE: Reboot is required to apply changes to currently running processes."

    # 조치 후 재검증
    local af_users=()
    check_uid0_users af_users AF_VULN_USERS

    if [ "$fail_count" -eq 0 ] && [ ${#af_users[@]} -eq 0 ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "All non-root UID 0 accounts have been fixed."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        for user in "${af_users[@]}"; do
            log_detected "Still UID 0: $user"
        done
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["IA-2"],
    "check_target": "Prohibit non-root accounts with UID 0",
    "discussion": "Good: No non-root account has UID 0.\\nVulnerable: A non-root account has UID 0, granting root-equivalent privileges.",
    "check_content": "awk -F: '(\$3==0 && \$1!=\"root\"){print \$1}' /etc/passwd",
    "fix_text": "Step 1) Modify the UID in /etc/passwd using sed.\\nStep 2) Run usermod -u <new_uid> <username> to finalize account settings.\\nStep 3) Update home directory ownership: chown -R <new_uid> <home_dir>\\nStep 4) Reboot to apply changes to running processes.",
    "payload": {
        "severity": "high",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["Unauthorized root-equivalent access via UID 0 non-root account"],
        "TTP": ["T1136.001", "T1098"],
        "files_checked": ["/etc/passwd"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "non_root_uid0_users": $BF_VULN_USERS
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "non_root_uid0_users": $AF_VULN_USERS
        }
    ]
}
EOF
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ "$BACKUP_MADE" = "yes" ]; then
        log_info "$BACKUP_DIR"
    fi
}

main() {
    init_path
    detect
    remediate
    write_json
}

main
