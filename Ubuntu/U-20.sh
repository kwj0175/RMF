#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-20.log"
JSON_FILE="$DIR/results/U-20.json"
BACKUP_DIR="$DIR/backup/U-20"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"

# 점검 대상 파일 목록
PASSWD_FILE="/etc/passwd"
VSFTPD_CONFS="/etc/vsftpd/vsftpd.conf /etc/vsftpd.conf"
PROFTPD_CONFS="/etc/proftpd/proftpd.conf /etc/proftpd.conf /usr/local/proftpd/etc/proftpd.conf"

DETECTED_ITEMS=""
DETECTED_FILES=""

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
}

detect() {
    log "============================================================="
    log "\t\t[U-20] Anonymous FTP Deactivation"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target files: /etc/passwd, vsftpd.conf, proftpd.conf"

    # [Case 1] OS 계정 (ftp, anonymous) 존재 여부 점검
    if grep -qE "^(ftp|anonymous):" "$PASSWD_FILE"; then
        DETECT_STATUS="FAIL"
        DETECTED_ITEMS="$DETECTED_ITEMS [Case1_OS_Account]"
        DETECTED_FILES="$DETECTED_FILES $PASSWD_FILE"
    fi

    # [Case 2] ProFTPD 점검 (User ftp, UserAlias anonymous ftp 존재 여부)
    for conf in $PROFTPD_CONFS; do
        if [ -f "$conf" ]; then
            if grep -qiE "^[[:space:]]*(User[[:space:]]+ftp|UserAlias[[:space:]]+anonymous)" "$conf"; then
                DETECT_STATUS="FAIL"
                DETECTED_ITEMS="$DETECTED_ITEMS [Case2_ProFTPD]"
                DETECTED_FILES="$DETECTED_FILES $conf"
            fi
        fi
    done

    # [Case 3] vsFTPD 점검 (anonymous_enable=YES 존재 여부)
    for conf in $VSFTPD_CONFS; do
        if [ -f "$conf" ]; then
            if grep -qiE '^[[:space:]]*anonymous_enable[[:space:]]*=[[:space:]]*yes' "$conf"; then
                DETECT_STATUS="FAIL"
                DETECTED_ITEMS="$DETECTED_ITEMS [Case3_vsFTPD]"
                DETECTED_FILES="$DETECTED_FILES $conf"
            fi
        fi
    done

    log "\n======================= Detect Result ======================="
    if [[ "$DETECT_STATUS" == "FAIL" ]]; then
        log_detected "Detect status: $DETECT_STATUS"
        log_detected "Vulnerable items: $DETECTED_ITEMS"
        log_detected "Vulnerable files: $DETECTED_FILES"
    else
        log_ok "Detect status: $DETECT_STATUS"
        log_ok "No Anonymous FTP vulnerabilities detected across all cases."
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
            *)       DO_REMEDIATE="yes" ;;
        esac
    fi

    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"
        return
    fi

    log "\n===================== Remediate Result ======================"

    # [Case 1 조치] OS 계정 삭제
    if echo "$DETECTED_ITEMS" | grep -q "Case1"; then
        backup "$PASSWD_FILE"
        for acc in ftp anonymous; do
            if grep -qE "^${acc}:" "$PASSWD_FILE"; then
                userdel "$acc" 2>/dev/null
                log_patched "Deleted OS account: $acc"
                log_info "Note: Files owned by '$acc' may remain orphaned. Run 'find / -nouser' to locate them."
            fi
        done
    fi

    # [Case 2 조치] ProFTPD 설정 주석 처리 및 데몬 재시작
    if echo "$DETECTED_ITEMS" | grep -q "Case2"; then
        for conf in $PROFTPD_CONFS; do
            if echo "$DETECTED_FILES" | grep -q "$conf"; then
                backup "$conf"
                # User ftp, Group ftp, UserAlias anonymous 라인 맨 앞에 # 추가
                sed -i -E 's/^[[:space:]]*(User|Group)[[:space:]]+ftp/#&/gi' "$conf"
                sed -i -E 's/^[[:space:]]*UserAlias[[:space:]]+anonymous/#&/gi' "$conf"
                log_patched "Commented out User/UserAlias in $conf"
            fi
        done
        
        if command -v systemctl >/dev/null 2>&1; then
            systemctl restart proftpd 2>/dev/null && log_info "Restarted proftpd"
        else
            service proftpd restart 2>/dev/null && log_info "Restarted proftpd"
        fi
    fi

    # [Case 3 조치] vsFTPD 설정 변경 및 데몬 재시작
    if echo "$DETECTED_ITEMS" | grep -q "Case3"; then
        for conf in $VSFTPD_CONFS; do
            if echo "$DETECTED_FILES" | grep -q "$conf"; then
                backup "$conf"
                # anonymous_enable=YES를 NO로 치환
                sed -i -E 's/^[[:space:]]*anonymous_enable[[:space:]]*=[[:space:]]*[Yy][Ee][Ss]/anonymous_enable=NO/gi' "$conf"
                log_patched "Set anonymous_enable=NO in $conf"
            fi
        done

        if command -v systemctl >/dev/null 2>&1; then
            systemctl restart vsftpd 2>/dev/null && log_info "Restarted vsftpd"
        else
            service vsftpd restart 2>/dev/null && log_info "Restarted vsftpd"
        fi
    fi

    REMEDIATE_STATUS="PASS"
    log_ok "Remediate status: $REMEDIATE_STATUS"
    log_ok "Anonymous FTP has been comprehensively disabled."
    log "=============================================================\n"
}

write_json() {
    # JSON 문자열에 쌍따옴표 등 이스케이프 처리가 필요할 수 있으므로 필터링
    SAFE_DETECTED_FILES=$(echo "$DETECTED_FILES" | sed 's/"/\\"/g' | xargs)
    
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6", "SC-7"],
    "check_target": "Anonymous FTP",
    "discussion": "Check and restrict anonymous FTP access across OS accounts, proftpd, and vsftpd.",
    "check_content": "Check /etc/passwd and FTP daemon configurations.",
    "fix_text": "Delete ftp accounts and disable anonymous access in daemon configurations.",
    "payload": {
        "severity": "high",
        "port": [21],
        "service": ["ftp"],
        "protocol": ["TCP"],
        "threat": ["Unauthorized Access", "Local Exploit"],
        "TTP": ["Initial Access"],
        "files_checked": ["/etc/passwd", "vsftpd.conf", "proftpd.conf"]
    },
    "results": [
        {
        "phase": "detect",
        "status": "$DETECT_STATUS",
        "BF_detected_cases": "$DETECTED_ITEMS",
        "BF_detected_files": "$SAFE_DETECTED_FILES"
        },
        {
        "phase": "remediate",
        "status": "$REMEDIATE_STATUS"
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
    
    echo ""
    log_info "Execution Completed."
    log_info "Log Path    : $LOG_FILE"
    log_info "JSON Path   : $JSON_FILE"
    log_info "Backup Path : $BACKUP_DIR/"
}

main
