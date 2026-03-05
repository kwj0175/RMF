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
_AUTO_ARG="${1:-}"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
BF_DETAILS="NONE"
AF_DETAILS="NONE"
BF_FOUND_COUNT=0
AF_FOUND_COUNT=0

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
    log "========================================================================"
    log "                  [U-13] Linux Security Assessment"
    log "========================================================================"
    log_info "$TS"
    log_info "assessment file: System SUID/SGID Files"

    local whitelist="/usr/bin/sudo|/usr/bin/passwd|/usr/bin/chsh|/usr/bin/chfn|/usr/bin/newgrp|/usr/bin/su|/usr/bin/mount|/usr/bin/umount|/usr/bin/gpasswd|/usr/bin/expiry|/usr/bin/crontab|/usr/bin/ssh-agent|/usr/bin/chage|/usr/bin/pkexec|/usr/sbin/unix_chkpwd|/usr/sbin/pppd|/usr/bin/fusermount3|/usr/sbin/pam_extrausers_chkpwd"

    local files
    files=$(find /usr/bin /usr/sbin /bin /sbin -user root \( -perm -4000 -o -perm -2000 \) 2>/dev/null | grep -vE "$whitelist")

    local vuln_count=0
    local details=""

    if [ -n "$files" ]; then
        while IFS= read -r f; do
            details="${details}${f}(Perm:$(stat -c '%a' "$f")) "
            ((vuln_count++))
        done <<< "$files"
    fi

    if [ "$vuln_count" -eq 0 ]; then
        DETECT_STATUS="PASS"
        BF_DETAILS="NONE"
    else
        DETECT_STATUS="FAIL"
        BF_DETAILS="$details"
    fi
    BF_FOUND_COUNT=$vuln_count

    log "========================== Detect Result =========================="
    if [ "$DETECT_STATUS" = "PASS" ]; then
        log_ok "Detect Status: PASS"
        log_ok "suspicious_suid_sgid_files: NONE"
    else
        log_detected "Detect Status: FAIL"
        log_detected "suspicious_suid_sgid_files: $BF_DETAILS"
    fi
}

# -------------------------------------------------------------------------
# 수정 로직 
# -------------------------------------------------------------------------
remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        AF_DETAILS="NONE"
        AF_FOUND_COUNT=0
        return
    fi

    local answer
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then answer="y"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then answer="n"
    else
        read -rp "Do you want to remove SUID/SGID bits? (Y/n): " answer
    fi
    log_file "[INFO] Do you want to remove SUID/SGID bits? (Y/n): $answer"

    case "$answer" in
        [Yy]|"")
            echo "$BF_DETAILS" | tr ' ' '\n' | while IFS= read -r item; do
                [ -n "$item" ] || continue
                local target
                target=$(printf '%s' "$item" | cut -d'(' -f1)
                backup "$target"
                chmod -s "$target" && log_patched "$target"
            done

            # 재검증 (BF_ 변수 보호 후 재스캔)
            local saved_bf_details="$BF_DETAILS"
            local saved_bf_count="$BF_FOUND_COUNT"
            local whitelist="/usr/bin/sudo|/usr/bin/passwd|/usr/bin/chsh|/usr/bin/chfn|/usr/bin/newgrp|/usr/bin/su|/usr/bin/mount|/usr/bin/umount|/usr/bin/gpasswd|/usr/bin/expiry|/usr/bin/crontab|/usr/bin/ssh-agent|/usr/bin/chage|/usr/bin/pkexec|/usr/sbin/unix_chkpwd|/usr/sbin/pppd|/usr/bin/fusermount3|/usr/sbin/pam_extrausers_chkpwd"
            local af_files af_details="" af_count=0
            af_files=$(find /usr/bin /usr/sbin /bin /sbin -user root \( -perm -4000 -o -perm -2000 \) 2>/dev/null | grep -vE "$whitelist")
            if [ -n "$af_files" ]; then
                while IFS= read -r f; do
                    af_details="${af_details}${f}(Perm:$(stat -c '%a' "$f")) "
                    ((af_count++))
                done <<< "$af_files"
            fi
            BF_DETAILS="$saved_bf_details"
            BF_FOUND_COUNT="$saved_bf_count"
            AF_DETAILS="${af_details:-NONE}"
            AF_FOUND_COUNT=$af_count

            if [ "$af_count" -eq 0 ]; then
                REMEDIATE_STATUS="PASS"
            else
                REMEDIATE_STATUS="FAIL"
            fi

            log "========================= Remediate Result ========================="
            if [ "$REMEDIATE_STATUS" = "PASS" ]; then
                log_ok "Remediate Status: PASS"
                log_ok "suspicious_suid_sgid_files: NONE"
            else
                log_detected "Remediate Status: FAIL"
                log_detected "suspicious_suid_sgid_files: $AF_DETAILS"
            fi
            ;;
        *)
            REMEDIATE_STATUS="SKIPPED"
            AF_DETAILS="$BF_DETAILS"
            AF_FOUND_COUNT=$BF_FOUND_COUNT
            log_info "Remediation skipped by user request."
            ;;
    esac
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
    init_path
    detect
    remediate
    write_json

    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ -n "$BACKUP_FILE" ] && [ -f "$BACKUP_FILE" ]; then
        log_info "$BACKUP_FILE"
    fi
}

main