#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-20.log"
JSON_FILE="$DIR/results/U-20.json"
BACKUP_DIR="$DIR/backup/U-20"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

PASSWD_FILE="/etc/passwd"
VSFTPD_CONFS=("/etc/vsftpd/vsftpd.conf" "/etc/vsftpd.conf")
PROFTPD_CONFS=("/etc/proftpd/proftpd.conf" "/etc/proftpd.conf" "/usr/local/proftpd/etc/proftpd.conf")

BF_OS_ACCOUNT="no"
BF_PROFTPD_ANON="no"
BF_VSFTPD_ANON="no"
AF_OS_ACCOUNT="no"
AF_PROFTPD_ANON="no"
AF_VSFTPD_ANON="no"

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
    local ts base name

    if [ ! -f "$src" ]; then
        return
    fi

    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    local backup_path="$BACKUP_DIR/$name"

    cp -p -- "$src" "$backup_path"
    log_backup "$src -> $backup_path"
    BACKUP_MADE="yes"
}

check_anon_ftp() {
    local _os_var="$1"
    local _proftpd_var="$2"
    local _vsftpd_var="$3"

    # Case 1: OS 계정 (ftp, anonymous) 존재 여부
    if grep -qE '^(ftp|anonymous):' "$PASSWD_FILE" 2>/dev/null; then
        printf -v "$_os_var" "yes"
    else
        printf -v "$_os_var" "no"
    fi

    # Case 2: ProFTPD anonymous 설정
    printf -v "$_proftpd_var" "no"
    for conf in "${PROFTPD_CONFS[@]}"; do
        if [ -f "$conf" ] && grep -qiE '^[[:space:]]*(User[[:space:]]+ftp|UserAlias[[:space:]]+anonymous)' "$conf"; then
            printf -v "$_proftpd_var" "yes"
            break
        fi
    done

    # Case 3: vsftpd anonymous_enable=YES
    printf -v "$_vsftpd_var" "no"
    for conf in "${VSFTPD_CONFS[@]}"; do
        if [ -f "$conf" ] && grep -qiE '^[[:space:]]*anonymous_enable[[:space:]]*=[[:space:]]*yes' "$conf"; then
            printf -v "$_vsftpd_var" "yes"
            break
        fi
    done
}

detect() {
    log "============================================================="
    log "\t\t[U-20] Anonymous FTP Deactivation"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target: /etc/passwd, vsftpd.conf, proftpd.conf"

    check_anon_ftp BF_OS_ACCOUNT BF_PROFTPD_ANON BF_VSFTPD_ANON

    if [ "$BF_OS_ACCOUNT" = "yes" ]; then
        DETECT_STATUS="FAIL"
        log_detected "[Case 1] ftp/anonymous OS account exists in $PASSWD_FILE"
    fi
    if [ "$BF_PROFTPD_ANON" = "yes" ]; then
        DETECT_STATUS="FAIL"
        log_detected "[Case 2] ProFTPD anonymous access enabled (User ftp / UserAlias anonymous)"
    fi
    if [ "$BF_VSFTPD_ANON" = "yes" ]; then
        DETECT_STATUS="FAIL"
        log_detected "[Case 3] vsftpd anonymous_enable=YES found"
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "Anonymous FTP vulnerability detected."
    else
        log_ok "Detect status: PASS"
        log_ok "No anonymous FTP vulnerabilities detected."
    fi
    log "=============================================================\n"
}

remediate() {
    if [ "$DETECT_STATUS" != "FAIL" ]; then
        REMEDIATE_STATUS="PASS"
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
        return
    fi

    log "\n===================== Remediate Result ======================"

    # [Case 1] OS 계정 삭제
    if [ "$BF_OS_ACCOUNT" = "yes" ]; then
        backup "$PASSWD_FILE"
        for acc in ftp anonymous; do
            if grep -qE "^${acc}:" "$PASSWD_FILE"; then
                userdel "$acc" 2>/dev/null
                log_patched "Deleted OS account: $acc"
                log_info "Note: Files owned by '$acc' may remain. Run 'find / -nouser' to locate them."
            fi
        done
    fi

    # [Case 2] ProFTPD 설정 주석 처리
    if [ "$BF_PROFTPD_ANON" = "yes" ]; then
        for conf in "${PROFTPD_CONFS[@]}"; do
            if [ -f "$conf" ] && grep -qiE '^[[:space:]]*(User[[:space:]]+ftp|UserAlias[[:space:]]+anonymous)' "$conf"; then
                backup "$conf"
                sed -i -E 's/^([[:space:]]*(User|Group)[[:space:]]+ftp)/# \1/gi' "$conf"
                sed -i -E 's/^([[:space:]]*UserAlias[[:space:]]+anonymous)/# \1/gi' "$conf"
                log_patched "Commented out User/UserAlias anonymous in $conf"
            fi
        done
        if systemctl is-active --quiet proftpd 2>/dev/null; then
            systemctl restart proftpd
            log_info "Restarted proftpd"
        fi
    fi

    # [Case 3] vsftpd anonymous_enable=NO 로 변경
    if [ "$BF_VSFTPD_ANON" = "yes" ]; then
        for conf in "${VSFTPD_CONFS[@]}"; do
            if [ -f "$conf" ] && grep -qiE '^[[:space:]]*anonymous_enable[[:space:]]*=[[:space:]]*yes' "$conf"; then
                backup "$conf"
                sed -i -E 's/^([[:space:]]*)anonymous_enable[[:space:]]*=[[:space:]]*[Yy][Ee][Ss]/\1anonymous_enable=NO/gi' "$conf"
                log_patched "Set anonymous_enable=NO in $conf"
            fi
        done
        if systemctl is-active --quiet vsftpd 2>/dev/null; then
            systemctl restart vsftpd
            log_info "Restarted vsftpd"
        fi
    fi

    # 조치 후 재검증
    check_anon_ftp AF_OS_ACCOUNT AF_PROFTPD_ANON AF_VSFTPD_ANON

    if [ "$AF_OS_ACCOUNT" = "no" ] && [ "$AF_PROFTPD_ANON" = "no" ] && [ "$AF_VSFTPD_ANON" = "no" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "Anonymous FTP has been successfully disabled."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        [ "$AF_OS_ACCOUNT"    = "yes" ] && log_detected "ftp/anonymous OS account still exists"
        [ "$AF_PROFTPD_ANON" = "yes" ] && log_detected "ProFTPD anonymous access still enabled"
        [ "$AF_VSFTPD_ANON"  = "yes" ] && log_detected "vsftpd anonymous_enable still YES"
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["CM-7"],
    "check_target": "Anonymous FTP access (OS account, vsftpd, proftpd)",
    "discussion": "Good: No ftp/anonymous OS account exists, and FTP daemon configurations disable anonymous access.\\nVulnerable: ftp/anonymous OS account exists, or vsftpd anonymous_enable=YES, or ProFTPD User ftp/UserAlias anonymous is configured.",
    "check_content": "grep -E '^(ftp|anonymous):' /etc/passwd\\ngrep -i 'anonymous_enable' /etc/vsftpd.conf\\ngrep -iE 'User ftp|UserAlias anonymous' /etc/proftpd.conf",
    "fix_text": "Case 1) userdel ftp && userdel anonymous\\nCase 2) Comment out 'User ftp' / 'UserAlias anonymous' in proftpd.conf, restart proftpd\\nCase 3) Set anonymous_enable=NO in vsftpd.conf, restart vsftpd",
    "payload": {
        "severity": "high",
        "port": [21],
        "service": ["ftp", "vsftpd", "proftpd"],
        "protocol": ["TCP"],
        "threat": ["Unauthorized Access", "Anonymous File Access"],
        "TTP": ["T1190", "T1078"],
        "files_checked": ["/etc/passwd", "/etc/vsftpd.conf", "/etc/proftpd.conf"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "os_account_exists": "$BF_OS_ACCOUNT",
            "proftpd_anon_enabled": "$BF_PROFTPD_ANON",
            "vsftpd_anon_enabled": "$BF_VSFTPD_ANON"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "os_account_exists": "$AF_OS_ACCOUNT",
            "proftpd_anon_enabled": "$AF_PROFTPD_ANON",
            "vsftpd_anon_enabled": "$AF_VSFTPD_ANON"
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

    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ "$BACKUP_MADE" = "yes" ]; then
        log_info "$BACKUP_DIR"
    fi
}

main
