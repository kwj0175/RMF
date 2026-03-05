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
_AUTO_ARG="${1:-}"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
BF_DETAILS="NONE"
AF_DETAILS="NONE"
BF_FOUND_COUNT=0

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
        DETECT_STATUS="PASS"
        BF_DETAILS="NONE"
    else
        DETECT_STATUS="FAIL"
        BF_DETAILS="$details"
    fi
    BF_FOUND_COUNT=$vuln_count
}

# -------------------------------------------------------------------------
# 수정 로직 함수
# -------------------------------------------------------------------------
fn_remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        AF_DETAILS="NONE"
        return
    fi

    local answer
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then answer="y"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then answer="n"
    else
        read -rp "Proceed with remediation? (Y/n): " answer
    fi
    log_file "[INFO] Proceed with remediation? (Y/n): $answer"

    case "$answer" in
        [Yy]|"") ;;
        *)
            log_info "Remediation skipped by user request."
            REMEDIATE_STATUS="SKIPPED"
            AF_DETAILS="$BF_DETAILS"
            return
            ;;
    esac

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

    # 재검증 (BF_ 변수 보호)
    local saved_bf="$BF_DETAILS"
    local saved_count="$BF_FOUND_COUNT"
    fn_detect
    AF_DETAILS="$BF_DETAILS"
    BF_DETAILS="$saved_bf"
    BF_FOUND_COUNT="$saved_count"

    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
    else
        REMEDIATE_STATUS="FAIL"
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

    log "========================================================================"
    log "[U-14] Linux Security Assessment"
    log "========================================================================"
    log_info "$TS"
    log_info "assessment file: User Home Environment Files"

    fn_detect
    local initial_detect="$DETECT_STATUS"

    log "========================== Detect Result =========================="
    if [ "$DETECT_STATUS" = "PASS" ]; then
        log_ok "Detect Status: PASS"
        log_ok "vulnerable_env_files: NONE"
    else
        log_detected "Detect Status: FAIL"
        log_detected "vulnerable_env_files: $BF_DETAILS"
    fi

    fn_remediate

    if [ "$initial_detect" = "FAIL" ] && [ "$REMEDIATE_STATUS" != "SKIPPED" ]; then
        log "========================= Remediate Result ========================="
        if [ "$REMEDIATE_STATUS" = "PASS" ]; then
            log_ok "Remediate Status: PASS"
            log_ok "vulnerable_env_files: NONE"
        else
            log_detected "Remediate Status: FAIL"
            log_detected "vulnerable_env_files: $AF_DETAILS"
        fi
    fi

    write_json

    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ -n "$BACKUP_FILE" ] && [ -f "$BACKUP_FILE" ]; then
        log_info "$BACKUP_FILE"
    fi
}

main