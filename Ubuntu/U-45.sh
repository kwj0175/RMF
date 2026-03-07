#!/bin/bash
# U-45: su 명령어 특정 그룹만 허용

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-45.log"
JSON_FILE="$DIR/results/U-45.json"
BACKUP_DIR="$DIR/backup/U-45"

SU_BINARY="/usr/bin/su"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_GENERAL_USERS_COUNT=0
BF_SU_GROUP="N/A"
BF_SU_PERM="N/A"
AF_SU_GROUP="N/A"
AF_SU_PERM="N/A"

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
# /usr/bin/su 그룹 소유권 및 권한 점검
# 인자: _group_var _perm_var
# ==============================================================================

check_su_status() {
    local -n _group="$1"
    local -n _perm="$2"

    if [ ! -f "$SU_BINARY" ]; then
        _group="N/A"
        _perm="N/A"
        return
    fi

    _perm=$(stat -c "%a" "$SU_BINARY" 2>/dev/null)
    _group=$(stat -c "%G" "$SU_BINARY" 2>/dev/null)
}

# ==============================================================================

detect() {
    log "============================================================="
    log "\t\t[U-45] su Command Access Restriction"
    log "============================================================="
    log_info "Time: $TS"
    log_info "File: $SU_BINARY"

    # 일반 사용자(UID 1000~65533) 존재 여부 확인
    local general_users
    general_users=$(awk -F: '$3 >= 1000 && $3 < 65534 {print $1}' /etc/passwd 2>/dev/null)
    BF_GENERAL_USERS_COUNT=$(echo "$general_users" | grep -c . 2>/dev/null || echo 0)

    if [ -z "$general_users" ]; then
        log_info "No general users found (UID 1000~65533). Restriction not required."
        DETECT_STATUS="PASS"
        log "\n======================= Detect Result ======================="
        log_ok "Detect status: PASS"
        log_ok "Only root account exists — su restriction not applicable."
        log "=============================================================\n"
        return
    fi

    log_info "General users: $(echo "$general_users" | tr '\n' ' ')"

    check_su_status BF_SU_GROUP BF_SU_PERM

    if [ "$BF_SU_GROUP" = "N/A" ]; then
        log_info "$SU_BINARY not found — su restriction not applicable."
        DETECT_STATUS="PASS"
        log "\n======================= Detect Result ======================="
        log_ok "Detect status: PASS"
        log_ok "$SU_BINARY does not exist."
        log "=============================================================\n"
        return
    fi

    log_info "Current group: $BF_SU_GROUP"
    log_info "Current perm : $BF_SU_PERM"

    log "\n======================= Detect Result ======================="
    if [ "$BF_SU_PERM" = "4750" ] && [ "$BF_SU_GROUP" != "root" ]; then
        DETECT_STATUS="PASS"
        log_ok "Detect status: PASS"
        log_ok "su is restricted to group '$BF_SU_GROUP' with permission 4750."
    else
        DETECT_STATUS="FAIL"
        log_detected "Detect status: FAIL"
        [ "$BF_SU_GROUP" = "root" ] && log_detected "Group ownership is 'root' — not restricted to a dedicated group."
        [ "$BF_SU_PERM" != "4750" ] && log_detected "Permission is $BF_SU_PERM (expected: 4750)."
    fi
    log "=============================================================\n"
}

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        AF_SU_GROUP="$BF_SU_GROUP"
        AF_SU_PERM="$BF_SU_PERM"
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
        AF_SU_GROUP="$BF_SU_GROUP"
        AF_SU_PERM="$BF_SU_PERM"
        return
    fi

    log "\n===================== Remediate Result ======================"

    backup "$SU_BINARY"

    local remediate_ok=true

    # Step 1: wheel 그룹이 없으면 생성
    if [ "$BF_SU_GROUP" = "root" ]; then
        if ! getent group wheel >/dev/null 2>&1; then
            if groupadd wheel; then
                log_patched "Group 'wheel' created."
            else
                log_error "Failed to create 'wheel' group."
                remediate_ok=false
            fi
        else
            log_info "Group 'wheel' already exists."
        fi

        # Step 2: 그룹 소유권 변경
        if [ "$remediate_ok" = true ]; then
            if chgrp wheel "$SU_BINARY"; then
                log_patched "Group ownership changed to 'wheel': $SU_BINARY"
            else
                log_error "Failed to change group ownership of $SU_BINARY."
                remediate_ok=false
            fi
        fi
    fi

    # Step 3: 권한 4750 설정
    if [ "$remediate_ok" = true ]; then
        if chmod 4750 "$SU_BINARY"; then
            log_patched "Permission set to 4750: $SU_BINARY"
        else
            log_error "Failed to set permission 4750 on $SU_BINARY."
            remediate_ok=false
        fi
    fi

    log_info "NOTE: Add authorized users to the 'wheel' group: usermod -aG wheel <username>"

    # 조치 후 재검증
    check_su_status AF_SU_GROUP AF_SU_PERM

    if [ "$AF_SU_PERM" = "4750" ] && [ "$AF_SU_GROUP" != "root" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "su restricted to group '$AF_SU_GROUP' with permission 4750."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "group=$AF_SU_GROUP, perm=$AF_SU_PERM"
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6"],
    "check_target": "Restrict su command usage to a specific group",
    "discussion": "Good: su is owned by a non-root group with permission 4750, or no general users exist.\\nVulnerable: su is accessible to all users (group=root or perm != 4750).",
    "check_content": "stat /usr/bin/su  # check group ownership and permissions",
    "fix_text": "Step 1) Create 'wheel' group: groupadd wheel\\nStep 2) Change group ownership: chgrp wheel /usr/bin/su\\nStep 3) Set permission: chmod 4750 /usr/bin/su\\nStep 4) Add authorized users: usermod -aG wheel <username>",
    "payload": {
        "severity": "low",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["Privilege escalation via unrestricted su access"],
        "TTP": ["T1548.001", "T1078.003"],
        "files_checked": ["$SU_BINARY"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "general_users_count": $BF_GENERAL_USERS_COUNT,
            "su_group": "$BF_SU_GROUP",
            "su_perm": "$BF_SU_PERM"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "su_group": "$AF_SU_GROUP",
            "su_perm": "$AF_SU_PERM"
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
