#!/bin/bash

TIMESTAMP="$(date '+%Y-%m-%dT%H:%M:%S%z')"          # 실행 날짜 및 시간(KST) 2025-11-29 23:59:59+09:00
DIR="$(cd "$(dirname "$0")" && pwd)"         # 점검 스크립트가 위치한 경로
LOG_FILE="$DIR/logs/U-52.log"            # 로그 파일 저장 경로 및 파일명
JSON_FILE="$DIR/results/U-52.json"     # 결과 파일 저장 경로 및 파일명
BACKUP_FILE=""
BACKUP_DIR="$DIR/backup/U-52"
_AUTO_ARG="${1:-}"

DETECT_STATUS="FAIL"            # 탐지 결과 (PASS / FAIL)
REMEDIATE_STATUS="FAIL"         # 수정 결과 (PASS / FAIL)

FILE_PASSWD="/etc/passwd"       # 점검 할 파일명

CURRENT_UID_DUP="UNKNOWN"       # 현재 UID 중복 여부
REMEDIATED_UID_DUP="UNKNOWN"    # 수정된 UID 중복 여부

CURRENT_DUP_UIDS="UNKNOWN"      # 현재 중복 UID 목록
REMEDIATED_DUP_UIDS="UNKNOWN"   # 수정된 중복 UID 목록

init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")"
}

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }
# [INFO] -> white
log_info() { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
# [OK] -> green, BOLD
log_ok() { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
# [DETECTED] -> orange (yellow), BOLD
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
# [ERROR] -> red, BOLD
log_error() { echo -e "\033[31m\033[1m[ERROR] $*\033[0m"; log_file "[ERROR] $*"; }
# [BACKUP] -> white
log_backup() { echo -e "\033[37m[BACKUP] $*\033[0m"; log_file "[BACKUP] $*"; }
# [PATCHED] -> green, BOLD
log_patched() { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup() {
    local src="$1"
    local ts base name
    mkdir -p "$BACKUP_DIR"

    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    BACKUP_FILE="$BACKUP_DIR/$name"

    if [ -f "$src" ]; then
        cp -p -- "$src" "$BACKUP_FILE"
        log_backup "$src -> $name"
    else
        log_backup "$src no backup"
    fi
}

## 사용 가능한 다음 UID를 찾는 함수
find_next_available_uid() {
    local uid=$1    # 사용하려는 UID 값

    while awk -F: -v u="$uid" '$3 == u {exit 0} END {exit 1}' "$FILE_PASSWD"; do
        # 동일한 UID가 이미 존재하는 경우
        ((uid++))
    done
    if [ "$uid" -gt "$UID_MAX" ]; then
        log_error "No available UIDs left (Limit: $UID_MAX)."
        echo ""
    else
        echo "$uid"
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-52] Prohibit duplicate UIDs"
    log "============================================================="
    log_info $TIMESTAMP
    log_info "assessment file: $FILE_PASSWD"

    ## 시스템의 UID 범위 가져오기 (/etc/login.defs 파일)
    UID_MIN=$(awk '/^UID_MIN/ {print $2; exit}' /etc/login.defs 2>/dev/null || echo "")
    UID_MAX=$(awk '/^UID_MAX/ {print $2; exit}' /etc/login.defs 2>/dev/null || echo "")

    UID_MIN=${UID_MIN:-1000}        # UID 최솟값 (기본값 1000)
    UID_MAX=${UID_MAX:-60000}       # UID 최댓값 (기본값 60000)

    ## 1. 중복된 UID 탐지
    if [ ! -r "$FILE_PASSWD" ]; then
        # /etc/passwd 파일을 읽지 못한 경우
        log_error "$FILE_PASSWD file does not exist or is not readable."
        DETECT_STATUS="FAIL"
        CURRENT_UID_DUP="UNKNOWN"
        CURRENT_DUP_UIDS="UNKNOWN"
    else
        # UID(세 번째 필드) 정렬 후 중복되는 값만 저장(빈 줄 제외)
        # ex) user1(계정명):x(패스워드):1000(UID)
        DUPLICATE_UIDS=$(awk -F: 'NF > 0 {print $3}' "$FILE_PASSWD" | sort -n | uniq -d)

        if [ -n "$DUPLICATE_UIDS" ]; then
            # 중복된 UID가 존재하는 경우
            log_info "User accounts are configured with the same UID."
            DETECT_STATUS="FAIL"
            CURRENT_UID_DUP="YES"
            CURRENT_DUP_UIDS=$(echo "$DUPLICATE_UIDS" | paste -sd ',')

            # 중복된 UID를 가진 사용자 계정(첫 번째 필드) 목록 출력
            for uid in $DUPLICATE_UIDS; do
                USERS=$(awk -F: -v u="$uid" '$3 == u {print $1}' "$FILE_PASSWD" | paste -sd ',')
                log_info "UID $uid is shared by: $USERS"
            done
        else
            # 중복된 UID가 존재하지 않는 경우
            log_info "No user accounts are configured with the same UID."
            DETECT_STATUS="PASS"
            CURRENT_UID_DUP="NO"
            CURRENT_DUP_UIDS="NONE"
        fi
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "PASS" ] && [ "$CURRENT_UID_DUP" = "NO" ]; then
        # 정상: 중복 UID 없음
        log_ok "Detect Status: $DETECT_STATUS"
        log_ok "UID Duplicated: $CURRENT_UID_DUP"
        log_ok "Duplicate UIDs: $CURRENT_DUP_UIDS"
    elif [ "$DETECT_STATUS" = "FAIL" ] && [ "$CURRENT_UID_DUP" = "YES" ]; then
        # 탐지: 중복 UID 존재
        log_detected "Detect Status: $DETECT_STATUS"
        log_detected "UID Duplicated: $CURRENT_UID_DUP"
        log_detected "Duplicate UIDs: $CURRENT_DUP_UIDS"
    else
        # 예외/비정상: 파일 미가독, 값 꼬임(UNKNOWN 등)
        log_info "Detect Status: $DETECT_STATUS"
        log_error "UID Duplicated: $CURRENT_UID_DUP"
        log_info "Duplicate UIDs: $CURRENT_DUP_UIDS"
    fi
    log "=============================================================\n"
}

remediate() {
    if [ "$DETECT_STATUS" == "PASS" ]; then
        # 점검 결과 양호 (동일한 UID로 설정된 사용자 계정이 없음)
        log_info "No user accounts are configured with the same UID. No change required."
        REMEDIATE_STATUS="PASS"
        REMEDIATED_UID_DUP=$CURRENT_UID_DUP
        REMEDIATED_DUP_UIDS=$CURRENT_DUP_UIDS
        return
    fi

    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then
        DO_REMEDIATE="yes"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then
        DO_REMEDIATE="no"
    else
        read -rp "Do you want remediate? (Y/n): " answer
        case "$answer" in
            [Yy]|"") DO_REMEDIATE="yes" ;;
            [Nn])    DO_REMEDIATE="no"  ;;
            *)       DO_REMEDIATE="yes" ;;
        esac
    fi

    log_file "[INFO] Do you want remediate? (Y/n): $DO_REMEDIATE"

    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Remediation skipped by user request."
        return
    fi

    backup "$FILE_PASSWD"

    ALL_CHANGED="YES"   # 중복 UID 수정 여부
        
    # 현재 사용 중인 가장 큰 UID 찾기 (없다면 UID 최솟값)
    MAX_USED_UID=$(awk -F: -v min="$UID_MIN" -v max="$UID_MAX" '$3 >= min && $3 <= max {print $3}' "$FILE_PASSWD" | sort -n | tail -1)
    NEXT_UID=$(( ${MAX_USED_UID:-$UID_MIN} + 1))
    log_info "New UIDs will start from: $NEXT_UID"
    
    for uid in $DUPLICATE_UIDS; do
        if [ "$uid" -lt "$UID_MIN" ]; then
            # 시스템 계정용 UID 건너뛰기
            log_info "UID $uid is a system account. Skip remediation."
            continue
        fi
        
        # 같은 UID를 가진 사용자 목록 배열로 저장 (첫 번째 사용자는 유지, 나머지는 변경)
        USER_LIST=($(awk -F: -v u="$uid" '$3 == u {print $1}' "$FILE_PASSWD"))
        FIRST_USER="${USER_LIST[0]}"
        log_info "UID $uid: Keeping user '$FIRST_USER'. Changing users: '${USER_LIST[@]:1}'"

        for user in "${USER_LIST[@]:1}"; do
            # 해당 사용자가 현재 프로세스를 실행 중인지 확인
            if pgrep -u "$user" > /dev/null 2>&1; then
                log_error "User '$user' has running processes. Cannot change UID. Skipping."
                ALL_CHANGED="NO"
                continue
            fi

            # 사용 가능한 새 UID 찾기
            NEW_UID=$(find_next_available_uid $NEXT_UID)
            if [ -n "$NEW_UID" ]; then
                NEXT_UID=$((NEW_UID + 1))
            else
                ALL_CHANGED="NO"
                break 2
            fi
            
            # usermod 명령어로 UID 변경
            if usermod -u "$NEW_UID" "$user"; then
                log_patched "Changed UID of $user from $uid to $NEW_UID."
            else
                log_error "Failed to change UID for $user."
                ALL_CHANGED="NO"
            fi
        done
    done

    if [ "$ALL_CHANGED" = "YES" ]; then
        log_info "All duplicate UIDs have been changed."
        REMEDIATE_STATUS="PASS"
        REMEDIATED_UID_DUP="NO"
        REMEDIATED_DUP_UIDS="NONE"
    else
        log_info "Some UIDs could not be changed."
        REMEDIATE_STATUS="FAIL"
        REMEDIATED_UID_DUP=$CURRENT_UID_DUP
        REMAINING=$(awk -F: 'NF > 0 {print $3}' "$FILE_PASSWD" | sort -n | uniq -d | paste -sd ',')
        REMEDIATED_DUP_UIDS="${REMAINING:-$CURRENT_DUP_UIDS}"
    fi

    log "\n===================== Remediate Result ======================"
    if [ "$REMEDIATE_STATUS" = "PASS" ] && [ "$REMEDIATED_UID_DUP" = "NO" ]; then
        log_ok "Remediate Status: $REMEDIATE_STATUS"
        log_ok "UID Duplicated: $REMEDIATED_UID_DUP"
        log_ok "Duplicate UIDs: $REMEDIATED_DUP_UIDS"
    elif [ "$REMEDIATE_STATUS" = "FAIL" ] && [ "$REMEDIATED_UID_DUP" = "YES" ]; then
        log_detected "Remediate Status: $REMEDIATE_STATUS"
        log_detected "UID Duplicated: $REMEDIATED_UID_DUP"
        log_detected "Duplicate UIDs: $REMEDIATED_DUP_UIDS"
    else
        log_info "Remediate Status: $REMEDIATE_STATUS"
        log_error "UID Duplicated: $REMEDIATED_UID_DUP"
        log_info "Duplicate UIDs: $REMEDIATED_DUP_UIDS"
    fi
    log "=============================================================\n"
    log_info $LOG_FILE
    log_info $JSON_FILE
    log_info $BACKUP_FILE
}

write_json() {
cat > "$JSON_FILE" <<EOF
{
    "date": "$TIMESTAMP",
    "control_family": ["AC-6"],
    "check_target": "Prohibit duplicate UIDs",
    "discussion": "Good: No user accounts are configured with the same UID.\nVulnerable: User accounts are configured with the same UID.",
    "check_content": "#cat /etc/passwd",
    "fix_text": "Change the UID of user accounts configured with the same UID by using the usermod command.\n#usermod -u <new_UID> <user_name>",
    "payload": {
        "severity": "medium",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["System User Recognition Issue", "Redundant Permission", "Audit Trail Issue"],
        "TTP": ["T1078", "T1098", "T1136.001", "T1087.001", "T1036"],
        "files_checked": ["$FILE_PASSWD"]
    },
    "results": [
        {
        "phase": "detect",
        "status": "$DETECT_STATUS",
        "uid_duplicated": "$CURRENT_UID_DUP",
        "duplicate_uids": "$CURRENT_DUP_UIDS"
        },
        {
        "phase": "remediate",
        "status": "$REMEDIATE_STATUS",
        "uid_duplicated": "$REMEDIATED_UID_DUP",
        "duplicate_uids": "$REMEDIATED_DUP_UIDS"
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
}

main