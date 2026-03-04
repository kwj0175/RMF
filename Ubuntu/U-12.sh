#!/bin/bash

# -------------------------------------------------------------------------
# 사용 변수/경로 지정
# -------------------------------------------------------------------------

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"     # 점검 실행 날짜(KST) EX: 2025-08-29T00:00:00+0900
DIR="$(cd "$(dirname "$0")" && pwd)"    # 점검 스크립트가 위치한 경로

LOG_FILE="$DIR/logs/U-12.log"
JSON_FILE="$DIR/results/U-12.json"
BACKUP_DIR="$DIR/backup/U-12" 
BACKUP_FILE=""      

## 점검 할 파일명
FILE_SERVICES="/etc/services"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
BF_OWNER="N/A" 
BF_PERM="N/A"
AF_OWNER="N/A"
AF_PERM="N/A"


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
# 점검 로직
# -------------------------------------------------------------------------

fn_detect() {
    if [ ! -f "$FILE_SERVICES" ]; then
        log_error "Target file not found ($FILE_SERVICES)."
        DETECT_STATUS="N/A"
        return 1
    fi

    BF_OWNER=$(stat -c '%U' "$FILE_SERVICES")
    BF_PERM=$(stat -c '%a' "$FILE_SERVICES")
    # 권한이 4자리일 경우 마지막 3자리만 사용
    BF_PERM="${BF_PERM: -3}"

    local is_owner_ok="no"
    [[ "$(stat -c '%u' "$FILE_SERVICES")" =~ ^(0|2|3)$ ]] && is_owner_ok="yes"

    local u=${BF_PERM:0:1}; local g=${BF_PERM:1:1}; local o=${BF_PERM:2:1}
    local is_perm_ok="no"
    [ "$u" -le 6 ] && [ "$g" -le 4 ] && [ "$o" -le 4 ] && is_perm_ok="yes"

    if [ "$is_owner_ok" = "yes" ] && [ "$is_perm_ok" = "yes" ]; then
        DETECT_STATUS="PASS"
    else
        DETECT_STATUS="FAIL"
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
        read -rp "Do you want remediate? (Y/n): " answer
        case "$answer" in [Yy]|"") DO_REMEDIATE="yes" ;; *) DO_REMEDIATE="no" ;; esac
    fi

    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"
        AF_OWNER="$BF_OWNER"; AF_PERM="$BF_PERM"
        return
    fi

    backup "$FILE_SERVICES"

    chown root "$FILE_SERVICES" && log_patched "Changed owner of $FILE_SERVICES to root."
    chmod 644 "$FILE_SERVICES" && log_patched "Changed permissions of $FILE_SERVICES to 644."

    AF_OWNER=$(stat -c '%U' "$FILE_SERVICES")
    AF_PERM=$(stat -c '%a' "$FILE_SERVICES")
    AF_PERM="${AF_PERM: -3}"

    local af_uid=$(stat -c '%u' "$FILE_SERVICES")
    local u=${AF_PERM:0:1}; local g=${AF_PERM:1:1}; local o=${AF_PERM:2:1}

    if [[ "$af_uid" =~ ^(0|2|3)$ ]] && [ "$u" -le 6 ] && [ "$g" -le 4 ] && [ "$o" -le 4 ]; then
        REMEDIATE_STATUS="PASS"
        # 조치 성공 시 중복 변수 초기화
        log_info "All security patches have been verified."
    else
        REMEDIATE_STATUS="FAIL"
        log_error "Remediation verification failed."
    fi
}


# -------------------------------------------------------------------------
# 결과 저장
# -------------------------------------------------------------------------

write_json() {
cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-2"],
  "check_target": "/etc/services file owner and permission settings",
  "discussion": "Good: The owner is root (or bin, sys) and permission is 644 or lower.\\nVulnerable: The owner is not root (or bin, sys) or permission exceeds 644.",
  "check_content": "Check /etc/services file owner and permission",
  "fix_text": "Step 1) Change owner to root: # chown root /etc/services\\nStep 2) Change permission to 644: # chmod 644 /etc/services",
  "payload": {
    "severity": "medium",
    "port": [],
    "service": ["network services"],
    "protocol": [],
    "threat": ["Unauthorized service configuration changes", "System service manipulation"],
    "TTP": ["T1562.004", "T1205"],
    "files_checked": ["$FILE_SERVICES"]
  },
  "results": [
    { "phase": "detect", "status": "$DETECT_STATUS", "owner": "$BF_OWNER", "permissions": "$BF_PERM" },
    { "phase": "remediate", "status": "$REMEDIATE_STATUS", "owner": "$AF_OWNER", "permissions": "$AF_PERM" }
  ]
}
EOF
}

# -------------------------------------------------------------------------
# 메인 로직 
# -------------------------------------------------------------------------
main() {
    init_path
    [ "$EUID" -ne 0 ] && { log_error "Root privileges are required."; exit 1; }

    log "========================================================================"
    log "\t\t[U-12] Linux Security Assessment"
    log "========================================================================"
    log_info "$TS"
    log_info "assessment file: $FILE_SERVICES"

    fn_detect
    if [ "$DETECT_STATUS" == "FAIL" ]; then
        log_info "The /etc/services file has insecure permissions or owner."
        log_info "Current owner: $BF_OWNER, permissions: $BF_PERM"
    fi

    log "========================== Detect Result =========================="
    if [ "$DETECT_STATUS" == "PASS" ]; then
        log_ok "Detect Status: $DETECT_STATUS"
        log_ok "Owner: $BF_OWNER"
        log_ok "Permissions: $BF_PERM"
    else
        log_detected "Detect Status: $DETECT_STATUS"
        log_detected "Owner: $BF_OWNER"
        log_detected "Permissions: $BF_PERM"
    fi

    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log "========================================================================"
        fn_remediate
        log "========================= Remediate Result ========================="
        if [ "$REMEDIATE_STATUS" == "PASS" ]; then
            log_ok "Remediate Status: $REMEDIATE_STATUS"
            log_ok "Owner: $BF_OWNER"
            log_ok "Permissions: $BF_PERM"
        else
            log_error "Remediate Status: $REMEDIATE_STATUS"
            log_error "Owner: $AF_OWNER"
            log_error "Permissions: $AF_PERM"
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
