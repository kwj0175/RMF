#!/bin/bash

# -------------------------------------------------------------------------
# 사용 변수/경로 지정
# -------------------------------------------------------------------------
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"        
LOG_FILE="$DIR/logs/U-14.log"
JSON_FILE="$DIR/results/U-14.json"
BACKUP_DIR="$DIR/backup/U-14"   
BACKUP_FILE="" 

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
BF_DETAILS="NONE"
AF_DETAILS="NONE"
BF_FOUND_COUNT=0

BF_OWNER="N/A"; BF_PERM="N/A"
AF_OWNER="N/A"; AF_PERM="N/A"

UID_DUPLICATED="NO"
DUPLICATE_UIDS="NONE"

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
}

# -------------------------------------------------------------------------
# 로그/백업 함수 정의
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

# 환경파일 취약 여부 판단: 소유자 부적절 또는 group/other write 존재 시 취약
# return 0 = 취약, return 1 = 양호
is_env_file_vulnerable() {
    local owner="$1" perm="$2" user="$3"
    local write_bits=$(( 8#$perm & 8#22 ))  # group write(020) + other write(002)
    if [[ "$owner" != "root" && "$owner" != "$user" ]] || [ "$write_bits" -ne 0 ]; then
        return 0
    fi
    return 1
}


# -------------------------------------------------------------------------
# 점검 로직 함수
# -------------------------------------------------------------------------
fn_detect() {
    local vuln_count=0
    local details=""
    local env_files=(".profile" ".bashrc" ".bash_profile" ".bash_login" ".cshrc" ".kshrc" ".login" ".exrc" ".netrc")

    while IFS=: read -r user _ uid gid _ home _; do
        if [ "$uid" -eq 0 ] || [ "$uid" -ge 1000 ]; then
            if [ -d "$home" ]; then
                for file in "${env_files[@]}"; do
                    local target="$home/$file"
                    if [ -f "$target" ]; then
                        local owner perm
                        owner=$(stat -c '%U' "$target")
                        perm=$(stat -c '%a' "$target")
                        if is_env_file_vulnerable "$owner" "$perm" "$user"; then
                            details="${details}${target}(Owner:$owner, Perm:$perm) "
                            ((vuln_count++))
                            if [ "$BF_OWNER" = "N/A" ]; then
                                BF_OWNER="$owner"; BF_PERM="$perm"
                            fi
                        fi
                    fi
                done
            fi
        fi
    done < /etc/passwd

    if [ "$vuln_count" -eq 0 ]; then
        DETECT_STATUS="PASS"; UID_DUPLICATED="NO"; DUPLICATE_UIDS="NONE"
    else
        DETECT_STATUS="FAIL"; UID_DUPLICATED="YES"; DUPLICATE_UIDS="$details"
    fi
    BF_DETAILS="$DUPLICATE_UIDS"
    BF_FOUND_COUNT=$vuln_count
}

# -------------------------------------------------------------------------
# 수정 로직 함수
# -------------------------------------------------------------------------
fn_remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"; AF_DETAILS="NONE"
        AF_OWNER="verified"; AF_PERM="verified"
        return
    fi

    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then
        DO_REMEDIATE="yes"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then
        DO_REMEDIATE="no"
    else
        read -rp "Proceed with remediation? (Y/n): " answer
        case "$answer" in [Yy]|"") DO_REMEDIATE="yes" ;; *) DO_REMEDIATE="no" ;; esac
    fi

    if [ "$DO_REMEDIATE" = "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"; AF_DETAILS="$BF_DETAILS"
        AF_OWNER="$BF_OWNER"; AF_PERM="$BF_PERM"
        return
    fi

    local env_files=(".profile" ".bashrc" ".bash_profile" ".bash_login" ".cshrc" ".kshrc" ".login" ".exrc" ".netrc")
    while IFS=: read -r user _ uid _ _ home _; do
        if [ "$uid" -eq 0 ] || [ "$uid" -ge 1000 ]; then
            if [ -d "$home" ]; then
                for file in "${env_files[@]}"; do
                    local target="$home/$file"
                    if [ -f "$target" ]; then
                        local owner perm
                        owner=$(stat -c '%U' "$target")
                        perm=$(stat -c '%a' "$target")
                        if is_env_file_vulnerable "$owner" "$perm" "$user"; then
                            backup "$target"
                            chown "$user" "$target" && log_patched "$target owner -> $user"
                            chmod go-w "$target" && log_patched "$target permission hardened"
                        fi
                    fi
                done
            fi
        fi
    done < /etc/passwd

    fn_detect
    AF_DETAILS="$DUPLICATE_UIDS"
    
    # 조치 성공 시 Status를 PASS로 변경
    if [ "$DETECT_STATUS" == "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        AF_OWNER="verified"; AF_PERM="verified"
        log_info "All duplicate UIDs have been changed."
    else
        REMEDIATE_STATUS="FAIL"
        AF_OWNER="FAILED"; AF_PERM="FAILED"
    fi
}

# -------------------------------------------------------------------------
# 결과 저장 (JSON)
# -------------------------------------------------------------------------
write_json() {
cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-2"],
  "check_target": "User environment files ownership and permissions",
  "discussion": "Good: Home environment file owner is root or the account owner, and Other does not have write permission.\nVulnerable: The owner is inappropriate or Others have write permission.",
  "check_content": "Check owner and permissions of .profile, .bashrc, etc. in home directories",
  "fix_text": "Step 1) Change owner to account owner: # chown <user> <file>\nStep 2) Remove group/other write permission: # chmod go-w <file>",
  "payload": {
    "severity": "medium",
    "port": [],
    "service": ["shell", "user environment"],
    "protocol": [],
    "threat": ["Unauthorized environment modification", "User service manipulation"],
    "TTP": ["T1546.004", "T1037"],
    "files_checked": ["Home environment files (.bashrc, .profile, etc)"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "BF_found_count": $BF_FOUND_COUNT,
      "BF_vuln_files": "$BF_DETAILS"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "AF_vuln_files": "$AF_DETAILS"
    }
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
    log "[U-14] Linux Security Assessment"
    log "========================================================================"
    log_info "$TS"
    log_info "assessment file: User Home Environment Files"

    fn_detect
    if [ "$DETECT_STATUS" == "FAIL" ]; then
        log_info "User accounts are configured with insecure environment files."
        log_info "Vulnerable items: $BF_DETAILS"
    fi

    log "========================== Detect Result =========================="
    
    if [ "$DETECT_STATUS" == "PASS" ]; then
        log_ok "Detect Status: $DETECT_STATUS"
        log_ok "UID Duplicated: $UID_DUPLICATED"
        log_ok "Duplicate UIDs: $BF_DETAILS"
    else
        log_detected "Detect Status: $DETECT_STATUS"
        log_detected "UID Duplicated: $UID_DUPLICATED"
        log_detected "Duplicate UIDs: $BF_DETAILS"
    fi

    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log "========================================================================"
        fn_remediate
        log "========================= Remediate Result ========================="
        if [ "$REMEDIATE_STATUS" == "PASS" ]; then
            log_ok "Remediate Status: $REMEDIATE_STATUS"
            log_ok "UID Duplicated: NO"
            log_ok "Duplicate UIDs: NONE"
        else
            log_error "Remediate Status: $REMEDIATE_STATUS"
            log_error "UID Duplicated: YES"
            log_error "Duplicate UIDs: $AF_DETAILS"
        fi
    else
        REMEDIATE_STATUS="PASS"
        AF_DETAILS="NONE"
        AF_OWNER="verified"
        AF_PERM="verified"
    fi
    
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    [ -n "$BACKUP_FILE" ] && [ -f "$BACKUP_FILE" ] && log_info "$BACKUP_FILE" || log_info "No backup created"
    
    write_json
}

main