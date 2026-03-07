#!/bin/bash
# U-51: 계정이 존재하지 않는 GID 금지

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-51.log"
JSON_FILE="$DIR/results/U-51.json"
BACKUP_DIR="$DIR/backup/U-51"

PASSWD_FILE="/etc/passwd"
GROUP_FILE="/etc/group"
GSHADOW_FILE="/etc/gshadow"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

declare -a PASSWD_GID_ISSUES=()   # passwd가 참조하는 GID가 group에 없는 경우
declare -a GROUP_MEMBER_ISSUES=() # group 멤버가 passwd에 없는 경우
declare -a CANDIDATE_GROUPS=()    # 멤버도 없고 passwd에서도 미사용인 GID>=1000 그룹

BF_MISSING_GID_COUNT=0
BF_STALE_MEMBER_COUNT=0
BF_UNUSED_GROUP_COUNT=0
AF_MISSING_GID_COUNT=0
AF_STALE_MEMBER_COUNT=0
AF_UNUSED_GROUP_COUNT=0

# ==============================================================================

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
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
# 탐지 서브 함수
# ==============================================================================

# 1. /etc/passwd가 참조하는 GID가 /etc/group에 없는 경우
chk_passwd_gid() {
    local tmpdir="$1"
    while IFS=: read -r user _ uid gid _; do
        [ -z "$gid" ] && continue
        if ! grep -q "^[^:]*:[^:]*:${gid}:" "$GROUP_FILE" 2>/dev/null; then
            PASSWD_GID_ISSUES+=("${user}:${uid}:${gid}")
            log_detected "User '$user' references GID $gid not in $GROUP_FILE"
        fi
    done < "$tmpdir/passwd_user_gid.txt"
}

# 2. /etc/group 멤버에 있으나 /etc/passwd에 없는 계정
chk_group_members() {
    while IFS=: read -r gname _ gid members; do
        [ -z "$members" ] && continue
        IFS=, read -ra arr <<< "$members"
        for u in "${arr[@]}"; do
            [ -z "$u" ] && continue
            if ! getent passwd "$u" >/dev/null 2>&1; then
                GROUP_MEMBER_ISSUES+=("${gname}:${gid}:${u}")
                log_detected "Group '$gname' has non-existent member: $u"
            fi
        done
    done < "$GROUP_FILE"
}

# 3. GID>=1000이고 멤버도 없으며 passwd에서도 기본 그룹으로 미사용인 그룹
chk_unused_groups() {
    local tmpdir="$1"
    while IFS=: read -r gname _ gid members; do
        [ "$gid" -ge 1000 ] 2>/dev/null || continue
        [ -n "$members" ] && continue
        if ! grep -qx "$gid" "$tmpdir/passwd_primary_gids.txt" 2>/dev/null; then
            CANDIDATE_GROUPS+=("${gname}:${gid}")
            log_detected "Unused group (no members, not a primary GID): $gname (GID=$gid)"
        fi
    done < "$GROUP_FILE"
}

# ==============================================================================

detect() {
    log "============================================================="
    log "\t\t[U-51] Prohibit GIDs Without Associated Account"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Files: $PASSWD_FILE, $GROUP_FILE"

    local tmpdir
    tmpdir="$(mktemp -d)"
    # shellcheck disable=SC2064
    trap "rm -rf '$tmpdir'" EXIT

    # 전처리: passwd에서 사용 중인 기본 GID 목록
    awk -F: '{print $4}' "$PASSWD_FILE" | sort -u > "$tmpdir/passwd_primary_gids.txt"
    awk -F: '{print $1 ":" $2 ":" $3 ":" $4}' "$PASSWD_FILE" > "$tmpdir/passwd_user_gid.txt"

    chk_passwd_gid "$tmpdir"
    chk_group_members
    chk_unused_groups "$tmpdir"

    BF_MISSING_GID_COUNT=${#PASSWD_GID_ISSUES[@]}
    BF_STALE_MEMBER_COUNT=${#GROUP_MEMBER_ISSUES[@]}
    BF_UNUSED_GROUP_COUNT=${#CANDIDATE_GROUPS[@]}

    log "\n======================= Detect Result ======================="
    if [ "$BF_MISSING_GID_COUNT" -gt 0 ] || \
       [ "$BF_STALE_MEMBER_COUNT" -gt 0 ] || \
       [ "$BF_UNUSED_GROUP_COUNT" -gt 0 ]; then
        DETECT_STATUS="FAIL"
        log_detected "Detect status: FAIL"
    else
        log_ok "Detect status: PASS"
    fi

    if [ "$BF_MISSING_GID_COUNT" -gt 0 ]; then
        log_detected "Users referencing missing GID: $BF_MISSING_GID_COUNT"
    else
        log_ok "Users referencing missing GID: 0"
    fi
    if [ "$BF_STALE_MEMBER_COUNT" -gt 0 ]; then
        log_detected "Stale group members (no passwd entry): $BF_STALE_MEMBER_COUNT"
    else
        log_ok "Stale group members: 0"
    fi
    if [ "$BF_UNUSED_GROUP_COUNT" -gt 0 ]; then
        log_detected "Unused groups (GID>=1000, no members): $BF_UNUSED_GROUP_COUNT"
    else
        log_ok "Unused groups: 0"
    fi
    log "=============================================================\n"
}

# ==============================================================================
# 조치 서브 함수
# ==============================================================================

# 조치 1: 존재하지 않는 GID를 참조하는 계정 → quarantine 그룹으로 이동
fix_passwd_gid_issues() {
    [ ${#PASSWD_GID_ISSUES[@]} -eq 0 ] && return 0
    local qgroup="isa_quarantine"

    if ! getent group "$qgroup" >/dev/null 2>&1; then
        if groupadd "$qgroup"; then
            log_patched "Created quarantine group: $qgroup"
        else
            log_error "Failed to create quarantine group: $qgroup"
            return 1
        fi
    fi

    for item in "${PASSWD_GID_ISSUES[@]}"; do
        local user="${item%%:*}"
        if usermod -g "$qgroup" "$user" 2>/dev/null; then
            log_patched "Moved '$user' to group '$qgroup'"
        else
            log_error "Failed to move '$user' to '$qgroup'"
            return 1
        fi
    done
    return 0
}

# 조치 2: group 멤버에 있으나 passwd에 없는 계정 → gpasswd -d로 제거
fix_group_member_issues() {
    [ ${#GROUP_MEMBER_ISSUES[@]} -eq 0 ] && return 0

    for item in "${GROUP_MEMBER_ISSUES[@]}"; do
        local gname gid member
        gname=$(echo "$item" | cut -d: -f1)
        gid=$(echo "$item" | cut -d: -f2)
        member=$(echo "$item" | cut -d: -f3)

        if gpasswd -d "$member" "$gname" >/dev/null 2>&1; then
            log_patched "Removed ghost member '$member' from group '$gname'"
            # 멤버 제거 후 빈 그룹은 미사용 후보로 추가
            CANDIDATE_GROUPS+=("${gname}:${gid}")
        else
            log_error "Failed to remove '$member' from '$gname'"
            return 1
        fi
    done
    return 0
}

# 조치 3: 멤버도 없고 미사용인 그룹 → groupdel
fix_unused_groups() {
    [ ${#CANDIDATE_GROUPS[@]} -eq 0 ] && return 0

    # 중복 제거
    local -A seen=()
    for item in "${CANDIDATE_GROUPS[@]}"; do
        local gname="${item%%:*}"
        [ "${seen[$gname]+_}" ] && continue
        seen[$gname]=1
        if groupdel "$gname" 2>/dev/null; then
            log_patched "Deleted unused group: $gname"
        else
            log_error "Failed to delete group: $gname"
            return 1
        fi
    done
    return 0
}

# ==============================================================================

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        AF_MISSING_GID_COUNT=0
        AF_STALE_MEMBER_COUNT=0
        AF_UNUSED_GROUP_COUNT=0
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
        AF_MISSING_GID_COUNT="$BF_MISSING_GID_COUNT"
        AF_STALE_MEMBER_COUNT="$BF_STALE_MEMBER_COUNT"
        AF_UNUSED_GROUP_COUNT="$BF_UNUSED_GROUP_COUNT"
        return
    fi

    log "\n===================== Remediate Result ======================"

    backup "$PASSWD_FILE"
    backup "$GROUP_FILE"
    backup "$GSHADOW_FILE"

    local total_fail=0
    fix_group_member_issues || ((total_fail++))
    fix_passwd_gid_issues   || ((total_fail++))
    fix_unused_groups        || ((total_fail++))

    # 조치 후 재카운트
    local remaining_missing=0 remaining_stale=0 remaining_unused=0

    # missing GID 재검증
    while IFS=: read -r _ _ _ gid _; do
        [ -z "$gid" ] && continue
        grep -q "^[^:]*:[^:]*:${gid}:" "$GROUP_FILE" 2>/dev/null || ((remaining_missing++))
    done < "$PASSWD_FILE"

    # stale member 재검증
    while IFS=: read -r gname _ _ members; do
        [ -z "$members" ] && continue
        IFS=, read -ra arr <<< "$members"
        for u in "${arr[@]}"; do
            getent passwd "$u" >/dev/null 2>&1 || ((remaining_stale++))
        done
    done < "$GROUP_FILE"

    AF_MISSING_GID_COUNT=$remaining_missing
    AF_STALE_MEMBER_COUNT=$remaining_stale
    AF_UNUSED_GROUP_COUNT=$remaining_unused

    if [ $total_fail -eq 0 ] && \
       [ "$AF_MISSING_GID_COUNT" -eq 0 ] && \
       [ "$AF_STALE_MEMBER_COUNT" -eq 0 ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        [ "$AF_MISSING_GID_COUNT" -gt 0 ] && log_detected "Remaining missing GID users: $AF_MISSING_GID_COUNT"
        [ "$AF_STALE_MEMBER_COUNT" -gt 0 ] && log_detected "Remaining stale members: $AF_STALE_MEMBER_COUNT"
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-2"],
    "check_target": "Prohibit groups with no associated accounts in /etc/passwd",
    "discussion": "Good: No groups exist that have no associated user accounts.\\nVulnerable: Groups exist that are not associated with any account, or group members do not exist in /etc/passwd.",
    "check_content": "awk -F: '{print \$4}' /etc/passwd | sort -u  # primary GIDs in use\\ngrep -v '.*:.*:.*:.*' /etc/group  # groups with no members",
    "fix_text": "Step 1) Move users with missing primary GID to a safe group: usermod -g <group> <user>\\nStep 2) Remove non-existent members from groups: gpasswd -d <user> <group>\\nStep 3) Delete unused groups (GID>=1000, no members, no primary users): groupdel <group>",
    "payload": {
        "severity": "low",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["Privilege confusion via orphaned GID references"],
        "TTP": ["T1078"],
        "files_checked": ["$PASSWD_FILE", "$GROUP_FILE"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "missing_gid_users": $BF_MISSING_GID_COUNT,
            "stale_group_members": $BF_STALE_MEMBER_COUNT,
            "unused_groups": $BF_UNUSED_GROUP_COUNT
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "missing_gid_users": $AF_MISSING_GID_COUNT,
            "stale_group_members": $AF_STALE_MEMBER_COUNT,
            "unused_groups": $AF_UNUSED_GROUP_COUNT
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
