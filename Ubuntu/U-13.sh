#!/bin/bash

# -------------------------------------------------------------------------
# 사용 변수/경로 지정 
# -------------------------------------------------------------------------
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"        
LOG_FILE="$DIR/logs/U-13.log"
JSON_FILE="$DIR/results/U-13.json"
BACKUP_DIR="$DIR/backup/U-13"   
BACKUP_FILE="" 

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
BF_DETAILS="NONE"
AF_DETAILS="NONE"
BF_FOUND_COUNT=0
AF_FOUND_COUNT=0

BF_OWNER="root"; BF_PERM="SUID/SGID"
AF_OWNER="N/A"; AF_PERM="N/A"

UID_DUPLICATED="NO"
DUPLICATE_UIDS="NONE"

# -------------------------------------------------------------------------
# 초기 경로 및 로그 함수
# -------------------------------------------------------------------------
init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
}

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }
log_info() { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
log_ok() { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_error() { echo -e "\033[31m\033[1m[ERROR] $*\033[0m"; log_file "[ERROR] $*"; }
log_backup() { echo -e "\033[37m[BACKUP] $*\033[0m"; log_file "[BACKUP] $*"; }
log_patched() { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup() {
    local src="$1"
    local ts=$(date '+%Y%m%d_%H%M%S')
    BACKUP_FILE="$BACKUP_DIR/$(basename "$src").${ts}.bak"
    [ -f "$src" ] && cp -p -- "$src" "$BACKUP_FILE" && log_backup "$src -> $(basename "$BACKUP_FILE")"
}

# -------------------------------------------------------------------------
# 점검 로직 
# -------------------------------------------------------------------------
detect() {
    echo "========================================================================"
    echo "                  [U-13] Linux Security Assessment"
    echo "========================================================================"
    log_info "$TS"
    log_info "assessment file: System SUID/SGID Files"
    
    local whitelist="/usr/bin/sudo|/usr/bin/passwd|/usr/bin/chsh|/usr/bin/chfn|/usr/bin/newgrp|/usr/bin/su|/usr/bin/mount|/usr/bin/umount|/usr/bin/gpasswd|/usr/bin/expiry|/usr/bin/crontab|/usr/bin/ssh-agent|/usr/bin/chage|/usr/bin/pkexec|/usr/sbin/unix_chkpwd|/usr/sbin/pppd|/usr/bin/fusermount3|/usr/sbin/pam_extrausers_chkpwd"

    local files=$(find /usr/bin /usr/sbin /bin /sbin -user root \( -perm -4000 -o -perm -2000 \) 2>/dev/null | grep -vE "$whitelist")
    
    local vuln_count=0
    local details=""

    if [ -n "$files" ]; then
        for f in $files; do
            details="${details}${f}(Perm:$(stat -c '%a' "$f")) "
            ((vuln_count++))
        done
    fi

    if [ "$vuln_count" -eq 0 ]; then
        DETECT_STATUS="PASS"; UID_DUPLICATED="NO"; DUPLICATE_UIDS="NONE"
    else
        DETECT_STATUS="FAIL"; UID_DUPLICATED="YES"; DUPLICATE_UIDS="$details"
        log_info "Suspicious SUID/SGID files detected."
    fi
    BF_DETAILS="$DUPLICATE_UIDS"
    BF_FOUND_COUNT=$vuln_count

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
}

# -------------------------------------------------------------------------
# 수정 로직 
# -------------------------------------------------------------------------
remediate() {
    log "========================================================================"
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"; AF_DETAILS="NONE"
    else
        if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then answer="y"
        elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then answer="n"
        else
            read -rp "Do you want to remove SUID/SGID bits? (Y/n): " answer
        fi
        case "$answer" in [Yy]|"") 
            echo -e "$BF_DETAILS" | tr ' ' '\n' | while read -r item; do
                [ -n "$item" ] && { target=$(echo "$item" | cut -d'(' -f1); backup "$target"; chmod -s "$target" && log_patched "$target"; }
            done
            detect > /dev/null # 재검증 (출력은 숨김)
            AF_DETAILS="$DUPLICATE_UIDS"
            [ "$DETECT_STATUS" == "PASS" ] && { REMEDIATE_STATUS="PASS"; log_info "All patches verified."; } || REMEDIATE_STATUS="FAIL"
            ;;
        *) REMEDIATE_STATUS="SKIPPED"; AF_DETAILS="$BF_DETAILS"; log_info "Remediation skipped by user request."; ;;
        esac
    fi

    if [ "$DETECT_STATUS" = "FAIL" ]; then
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
    fi

log_info "$LOG_FILE"
log_info "$JSON_FILE"

if [ "$(ls -A $BACKUP_DIR 2>/dev/null)" ]; then
    log_info "Backup location: $BACKUP_DIR"
else
    log_info "No backup created"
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
    "check_target": "SUID, SGID configuration file inspection",
    "discussion": "Good: No unnecessary SUID/SGID bits on major executable files.\nVulnerable: Unnecessary or suspicious SUID/SGID bits are set on files.",
    "check_content": "Scan for files with 4000 or 2000 permissions owned by root",
    "fix_text": "Step 1) Identify unnecessary SUID/SGID files\nStep 2) Remove the bit: # chmod -s <file_name>",
    "payload": {
        "severity": "medium",
        "port": [],
        "service": ["system safety"],
        "protocol": [],
        "threat": ["Privilege escalation via SUID/SGID exploitation"],
        "TTP": ["T1548.001"],
        "files_checked": ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "BF_found_count": $BF_FOUND_COUNT,
            "BF_suid_sgid_files": "$BF_DETAILS"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "AF_suid_sgid_files": "$AF_DETAILS"
        }
    ]
}
EOF
}

# -------------------------------------------------------------------------
# 메인 로직
# -------------------------------------------------------------------------
main() {
    [ "$EUID" -ne 0 ] && { echo "[ERROR] Root privileges required."; exit 1; }
    init_path
    detect
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        remediate
    else
        REMEDIATE_STATUS="PASS"
        AF_DETAILS="NONE"
    fi
    write_json
}

main