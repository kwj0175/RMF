#!/bin/bash

# 1. 환경 설정 및 변수 초기화
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-50.log"
JSON_FILE="$DIR/results/U-50.json"
BACKUP_DIR="$DIR/backup/U-50"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="PASS"
ROOT_GROUP_EXISTS="no"
ROOT_GROUP_USERS=""
EXTRA_USERS=""
ROOT_GROUP_EXISTS_AFTER="$ROOT_GROUP_EXISTS"
ROOT_GROUP_USERS_AFTER="$ROOT_GROUP_USERS"
LATEST_BACKUP=""

init_path() { mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"; }

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }
log_info() { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
log_ok() { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_backup() { echo -e "\033[37m[BACKUP] $*\033[0m"; log_file "[BACKUP] $*"; }
log_patched() { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup() {
    local src="$1"
    local ts=$(date '+%Y%m%d_%H%M%S')
    local base="$(basename "$src")"
    local name="${base}.${ts}.bak"
    if [ -f "$src" ]; then
        LATEST_BACKUP="$BACKUP_DIR/$name"
        cp -p -- "$src" "$LATEST_BACKUP"
        log_backup "$src -> $name"
    fi
}

# 4. 점검 함수 (U-10 스타일의 존재 확인 로직 추가)
detect() {
    log "============================================================="
    log "\t\t[U-50] Minimum accounts in Admin Group"
    log "============================================================="
    log_info "$TS"
    log_info "assessment file: /etc/group"
    
    # root 그룹 존재 여부 확인
    if grep -q "^root:" /etc/group; then
        ROOT_GROUP_EXISTS="yes"
        # root 그룹의 멤버 리스트 추출 (root:x:0:root,test 에서 4번째 필드)
        ROOT_GROUP_USERS=$(grep "^root:" /etc/group | cut -d: -f4)
        
        # 취약 판단: root 외 다른 계정이 포함된 경우만 FAIL (빈 멤버는 Ubuntu 표준)
        EXTRA_USERS=$(echo "$ROOT_GROUP_USERS" | tr ',' '\n' | grep -v '^root$' | grep -v '^$' | tr '\n' ',' | sed 's/,$//')
        if [ -n "$EXTRA_USERS" ]; then
            DETECT_STATUS="FAIL"
        fi
    else
        ROOT_GROUP_EXISTS="no"
        DETECT_STATUS="FAIL" # 관리자 그룹이 없는 것도 비정상 상황
    fi

    log "====================== Detect Result ========================="
    if [ "$DETECT_STATUS" == "FAIL" ]; then
        log_detected "Detect Status: FAIL"
        log_detected "root_group_exists: $ROOT_GROUP_EXISTS"
        log_detected "root_group_members: ${ROOT_GROUP_USERS:-none}"
        log_detected "extra_members: $EXTRA_USERS"
    else
        log_ok "Detect Status: PASS"
        log_ok "root_group_exists: $ROOT_GROUP_EXISTS"
        log_ok "root_group_members: $ROOT_GROUP_USERS"
    fi
    log "=============================================================\n"
}

# 5. 조치 함수 (Step 2: 불필요 계정 삭제)
remediate() {
    if [[ "$DETECT_STATUS" != "FAIL" ]]; then
        log_info "Not vulnerable. Remediation skipped."
        return
    fi

    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then answer="y"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then answer="n"
    else
        printf "Proceed with remediation? (Y/n): "
        read answer < /dev/tty
    fi
    
    if [ "$answer" != "Y" ] && [ "$answer" != "y" ] && [ -n "$answer" ]; then
        log_info "Remediation skipped"
        REMEDIATE_STATUS="FAIL"
        ROOT_GROUP_EXISTS_AFTER="$ROOT_GROUP_EXISTS"
        ROOT_GROUP_USERS_AFTER="$ROOT_GROUP_USERS"
        return
    fi
    # __legacy__
    # case "$answer" in [Yy]|"") ;; *) log_info "Remediation skipped."; REMEDIATE_STATUS="FAIL"; return ;; esac

    log_info "Starting remediation..."
    backup "/etc/group"

    # root 외 계정만 제거 (root 명시 여부 및 빈 멤버 상태 보존)
    NEW_MEMBERS=$(echo "$ROOT_GROUP_USERS" | tr ',' '\n' | grep '^root$' | tr '\n' ',' | sed 's/,$//')
    sed -i "s|^root:x:0:.*|root:x:0:${NEW_MEMBERS}|" /etc/group
    log_patched "Removed extra members ($EXTRA_USERS) from root group"

    # 조치 후 상태값 갱신
    ## 호환성을 위해 detect 단계에서와 동일한 로직 사용
    ## 필요에 따라 반영이 제대로 안 됐을 경우 remediate status=fail 처리 필요
    if grep -q "^root:" /etc/group; then
        ROOT_GROUP_EXISTS_AFTER="yes"
    else
        ROOT_GROUP_EXISTS_AFTER="no"
    fi
    ROOT_GROUP_USERS_AFTER=$(grep "^root:" /etc/group | cut -d: -f4)

    log "\n====================== Remediate Result ======================"
    log_ok "Remediate Status: PASS"
    log_ok "root_group_members: $ROOT_GROUP_USERS_AFTER"
    log "=============================================================\n"
}

# 6. JSON 작성 (U-10 스타일의 exists 필드 포함)
write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-4", "SC-7"],
    "check_target": "Minimize accounts in administrator groups",
    "discussion": "Good : If unnecessary accounts are not registered in the administrator group. \nVulnerability: Unnecessary accounts are registered in the administrator group",
    "check_content": "Review currently registered accounts and remove unnecessary ones.",
    "fix_text": "Step 1) Open '/etc/group' file using vi editor \nStep 2) Delete unnecessary accounts registered in the root group \n(e.g. deleting unnecessary test accounts registered in root group \n(Before revision) root:x:0:root, test \n(After modification) root:x:0:root",
    "payload": {
        "severity": "low",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["Privilege escalation or unauthorized system configuration risk"],
        "TTP": ["T1098"],
        "files_checked": ["/etc/group"]
    },
    "results": [
        {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "root_group_exists": "$ROOT_GROUP_EXISTS",
      "root_group_members": "$ROOT_GROUP_USERS"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "root_group_exists": "$ROOT_GROUP_EXISTS_AFTER",
      "root_group_members": "$ROOT_GROUP_USERS_AFTER"
    }
  ]
}
EOF
}

main() {
    if [ "$EUID" -ne 0 ]; then echo "Error: Please run as root (sudo)."; exit 1; fi
    init_path
    detect
    remediate
    write_json
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ -n "$LATEST_BACKUP" ]; then log_info "$LATEST_BACKUP"; fi
}

main