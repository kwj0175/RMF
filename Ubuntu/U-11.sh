#!/bin/bash

# -------------------------------------------------------------------------
# 사용 변수/경로 지정
# -------------------------------------------------------------------------

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"        
LOG_FILE="$DIR/logs/U-11.log"
JSON_FILE="$DIR/results/U-11.json"
BACKUP_DIR="$DIR/backup/U-11"
_AUTO_ARG="${1:-}"
BACKUP_FILE=""

FILE_SYSLOG="/etc/syslog.conf"
FILE_RSYSLOG="/etc/rsyslog.conf"

TARGET_FILE=""
if [ -f "$FILE_SYSLOG" ]; then
    TARGET_FILE="$FILE_SYSLOG"
elif [ -f "$FILE_RSYSLOG" ]; then
    TARGET_FILE="$FILE_RSYSLOG"
fi

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
BF_OWNER="N/A" 
BF_PERM="N/A"
AF_OWNER="N/A"
AF_PERM="N/A"

UID_DUPLICATED="NO"
DUPLICATE_UIDS="NONE"

# 초기 경로 생성 함수
init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
}

# -------------------------------------------------------------------------
# 로그/에러/백업 함수 정의
# -------------------------------------------------------------------------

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


# -------------------------------------------------------------------------
# 점검 로직 함수화 
# -------------------------------------------------------------------------

fn_detect() {
    if [ -z "$TARGET_FILE" ]; then
        log_error "Target file not found."
        DETECT_STATUS="N/A"
        return 1
    fi

    # 현재 상태 수집
    BF_OWNER=$(stat -c '%U' "$TARGET_FILE")
    BF_PERM=$(stat -c '%a' "$TARGET_FILE")

    # 점검 기준: 소유자 root/bin/sys 및 권한 640 이하
    local is_owner_ok="no"
    [[ "$BF_OWNER" =~ ^(root|bin|sys)$ ]] && is_owner_ok="yes"

    local u=${BF_PERM:0:1}; local g=${BF_PERM:1:1}; local o=${BF_PERM:2:1}
    local is_perm_ok="no"
    [ "$u" -le 6 ] && [ "$g" -le 4 ] && [ "$o" -eq 0 ] && is_perm_ok="yes"

    if [ "$is_owner_ok" = "yes" ] && [ "$is_perm_ok" = "yes" ]; then
        DETECT_STATUS="PASS"
        UID_DUPLICATED="NO"
        DUPLICATE_UIDS="NONE"
    else
        DETECT_STATUS="FAIL"
        UID_DUPLICATED="YES"
        DUPLICATE_UIDS="Owner($BF_OWNER), Perm($BF_PERM)"
    fi
}


# -------------------------------------------------------------------------
# 수정 로직 함수화 
# -------------------------------------------------------------------------

fn_remediate() {
    if [ "$DETECT_STATUS" = "PASS" ] || [ "$DETECT_STATUS" = "N/A" ]; then
        REMEDIATE_STATUS="$DETECT_STATUS"
        AF_OWNER="$BF_OWNER"; AF_PERM="$BF_PERM"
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
        AF_OWNER="$BF_OWNER"; AF_PERM="$BF_PERM"
        return
    fi

    backup "$TARGET_FILE"


    chown root "$TARGET_FILE" && log_patched "Changed owner of $TARGET_FILE to root."
    chmod 640 "$TARGET_FILE" && log_patched "Changed permissions of $TARGET_FILE to 640."

    # 조치 후 상태 수집 및 검증
    AF_OWNER=$(stat -c '%U' "$TARGET_FILE")
    AF_PERM=$(stat -c '%a' "$TARGET_FILE")

    local af_is_owner_ok="no"
    [[ "$AF_OWNER" =~ ^(root|bin|sys)$ ]] && af_is_owner_ok="yes"

    local au=${AF_PERM:0:1}; local ag=${AF_PERM:1:1}; local ao=${AF_PERM:2:1}
    local af_is_perm_ok="no"
    [ "$au" -le 6 ] && [ "$ag" -le 4 ] && [ "$ao" -eq 0 ] && af_is_perm_ok="yes"

    if [ "$af_is_owner_ok" = "yes" ] && [ "$af_is_perm_ok" = "yes" ]; then
        REMEDIATE_STATUS="PASS"
        UID_DUPLICATED="NO"
        DUPLICATE_UIDS="NONE"
    else
        REMEDIATE_STATUS="FAIL"
        UID_DUPLICATED="YES"
        DUPLICATE_UIDS="Owner($AF_OWNER), Perm($AF_PERM)"
        log_error "Remediation verification failed."
    fi
}

# -------------------------------------------------------------------------
# 결과 저장 (JSON 형식)
# -------------------------------------------------------------------------
write_json() {
cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-2", "AC-6"],
  "check_target": "syslog configuration file owner and permission",
  "discussion": "Good: The syslog config file owner is root (or bin, sys) and permissions are 640 or less.\nVulnerable: The owner is not root (or bin, sys), or permissions exceed 640.",
  "check_content": "Check owner and permissions of /etc/syslog.conf or /etc/rsyslog.conf",
  "fix_text": "Step 1) Change owner to root: # chown root /etc/syslog.conf\nStep 2) Change permissions to 640: # chmod 640 /etc/syslog.conf",
  "payload": {
    "severity": "medium",
    "port": [],
    "service": ["syslog", "rsyslog"],
    "protocol": [],
    "threat": ["Unauthorized log modification", "Log manipulation"],
    "TTP": ["T1070.002", "T1562.002"],
    "files_checked": ["$TARGET_FILE"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "owner": "$BF_OWNER",
      "permissions": "$BF_PERM"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "owner": "$AF_OWNER",
      "permissions": "$AF_PERM"
    }
  ]
}
EOF
}

# -------------------------------------------------------------------------
# 실행 메인 로직
# -------------------------------------------------------------------------
main() {
    init_path
    [ "$EUID" -ne 0 ] && { log_error "Root privileges are required."; exit 1; }

    log "========================================================================"
    log "[U-11] Linux Security Assessment "
    log "========================================================================"
    log_info "$TS"
    log_info "assessment file: $TARGET_FILE"

    fn_detect
    if [ "$DETECT_STATUS" == "FAIL" ]; then
        log_info "The syslog configuration file has insecure permissions or owner."
        log_info "Current state is shared by: $DUPLICATE_UIDS"
    fi

    log "================================== Detect Result =================================="
    if [ "$DETECT_STATUS" == "PASS" ]; then
        log_ok "Detect Status: $DETECT_STATUS"
        log_ok "UID Duplicated: $UID_DUPLICATED"
        log_ok "Duplicate UIDs: $DUPLICATE_UIDS"
    else
        log_detected "Detect Status: $DETECT_STATUS"
        log_detected "UID Duplicated: $UID_DUPLICATED"
        log_detected "Duplicate UIDs: $DUPLICATE_UIDS"
    fi

    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log "========================================================================"
        fn_remediate
        log "================================== Remediate Result =================================="
        if [ "$REMEDIATE_STATUS" == "PASS" ]; then
            log_ok "Remediate Status: $REMEDIATE_STATUS"
            log_ok "UID Duplicated: $UID_DUPLICATED"
            log_ok "Duplicate UIDs: $DUPLICATE_UIDS"
        else
            log_error "Remediate Status: $REMEDIATE_STATUS"
            log_error "UID Duplicated: $UID_DUPLICATED"
            log_error "Duplicate UIDs: $DUPLICATE_UIDS"
        fi
    else
        REMEDIATE_STATUS="PASS"
        AF_OWNER="$BF_OWNER"
        AF_PERM="$BF_PERM"
    fi
    
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ -n "$BACKUP_FILE" ] && [ -f "$BACKUP_FILE" ]; then
        log_info "$BACKUP_FILE"
    else
        log_info "No backup created"
    fi

    write_json
}

main