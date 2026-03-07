#!/bin/bash
# U-50: 관리자 그룹에 최소한의 계정 포함

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-50.log"
JSON_FILE="$DIR/results/U-50.json"
BACKUP_DIR="$DIR/backup/U-50"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_ROOT_GROUP_EXISTS="no"
BF_ROOT_GROUP_MEMBERS=""
BF_EXTRA_MEMBERS=""
AF_ROOT_GROUP_EXISTS="no"
AF_ROOT_GROUP_MEMBERS=""
AF_EXTRA_MEMBERS=""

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
# /etc/group에서 root 그룹 상태 점검
# 인자: _exists_var _members_var _extra_var
# ==============================================================================

check_root_group() {
    local -n _exists="$1"
    local -n _members="$2"
    local -n _extra="$3"

    if grep -q "^root:" /etc/group 2>/dev/null; then
        _exists="yes"
        _members=$(grep "^root:" /etc/group | cut -d: -f4)
        _extra=$(echo "$_members" | tr ',' '\n' | grep -v '^root$' | grep -v '^$' \
                 | tr '\n' ',' | sed 's/,$//')
    else
        _exists="no"
        _members=""
        _extra=""
    fi
}

# ==============================================================================

detect() {
    log "============================================================="
    log "\t\t[U-50] Minimum Accounts in Admin Group"
    log "============================================================="
    log_info "Time: $TS"
    log_info "File: /etc/group"

    check_root_group BF_ROOT_GROUP_EXISTS BF_ROOT_GROUP_MEMBERS BF_EXTRA_MEMBERS

    log_info "root group exists : $BF_ROOT_GROUP_EXISTS"
    log_info "root group members: ${BF_ROOT_GROUP_MEMBERS:-none}"

    log "\n======================= Detect Result ======================="
    if [ "$BF_ROOT_GROUP_EXISTS" = "no" ]; then
        DETECT_STATUS="FAIL"
        log_detected "Detect status: FAIL"
        log_detected "root group not found in /etc/group."
    elif [ -n "$BF_EXTRA_MEMBERS" ]; then
        DETECT_STATUS="FAIL"
        log_detected "Detect status: FAIL"
        log_detected "Non-root accounts in root group: $BF_EXTRA_MEMBERS"
    else
        DETECT_STATUS="PASS"
        log_ok "Detect status: PASS"
        log_ok "root group contains no unnecessary accounts."
    fi
    log "=============================================================\n"
}

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        AF_ROOT_GROUP_EXISTS="$BF_ROOT_GROUP_EXISTS"
        AF_ROOT_GROUP_MEMBERS="$BF_ROOT_GROUP_MEMBERS"
        AF_EXTRA_MEMBERS=""
        return
    fi

    # root 그룹 자체가 없는 경우 자동 조치 불가
    if [ "$BF_ROOT_GROUP_EXISTS" = "no" ]; then
        log_info "root group does not exist — manual investigation required."
        REMEDIATE_STATUS="SKIPPED"
        AF_ROOT_GROUP_EXISTS="$BF_ROOT_GROUP_EXISTS"
        AF_ROOT_GROUP_MEMBERS="$BF_ROOT_GROUP_MEMBERS"
        AF_EXTRA_MEMBERS="$BF_EXTRA_MEMBERS"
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
        AF_ROOT_GROUP_EXISTS="$BF_ROOT_GROUP_EXISTS"
        AF_ROOT_GROUP_MEMBERS="$BF_ROOT_GROUP_MEMBERS"
        AF_EXTRA_MEMBERS="$BF_EXTRA_MEMBERS"
        return
    fi

    log "\n===================== Remediate Result ======================"

    backup "/etc/group"

    # root 그룹에서 root 이외 계정 제거
    local new_members
    new_members=$(echo "$BF_ROOT_GROUP_MEMBERS" | tr ',' '\n' | grep '^root$' \
                  | tr '\n' ',' | sed 's/,$//')
    sed -i "s|^root:x:0:.*|root:x:0:${new_members}|" /etc/group
    log_patched "Removed extra members ($BF_EXTRA_MEMBERS) from root group."

    # 조치 후 재검증
    check_root_group AF_ROOT_GROUP_EXISTS AF_ROOT_GROUP_MEMBERS AF_EXTRA_MEMBERS

    if [ -z "$AF_EXTRA_MEMBERS" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "root group members: ${AF_ROOT_GROUP_MEMBERS:-none}"
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "Still remaining: $AF_EXTRA_MEMBERS"
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6"],
    "check_target": "Minimize accounts in administrator group (root group in /etc/group)",
    "discussion": "Good: No unnecessary accounts are registered in the root group.\\nVulnerable: Non-root accounts exist in the root group.",
    "check_content": "grep '^root:' /etc/group",
    "fix_text": "Edit /etc/group — remove non-root accounts from the root group:\\n  (Before) root:x:0:root,test\\n  (After)  root:x:0:root",
    "payload": {
        "severity": "low",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["Privilege escalation via root group membership"],
        "TTP": ["T1098"],
        "files_checked": ["/etc/group"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "root_group_exists": "$BF_ROOT_GROUP_EXISTS",
            "root_group_members": "$BF_ROOT_GROUP_MEMBERS",
            "extra_members": "$BF_EXTRA_MEMBERS"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "root_group_exists": "$AF_ROOT_GROUP_EXISTS",
            "root_group_members": "$AF_ROOT_GROUP_MEMBERS",
            "extra_members": "$AF_EXTRA_MEMBERS"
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
