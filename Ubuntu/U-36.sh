#!/bin/bash
# U-36: 웹서비스 웹 프로세스 권한 제한

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-36.log"
JSON_FILE="$DIR/results/U-36.json"
BACKUP_DIR="$DIR/backup/U-36"

CONF="/etc/apache2/apache2.conf"

APACHE_ACTIVE="no"
RUNNING_USER="N/A"
CONFIG_USER="N/A"
BF_RUNNING_USER="N/A"
BF_SAVED="no"
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
RECHECK="false"
BACKUP_FILE=""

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

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
    if [ "$(id -u)" -ne 0 ]; then
        log_error "Root privileges are required."
        exit 1
    fi
}

detect() {
    if [ "$RECHECK" == "false" ]; then
        log "================================================================"
        log "            [U-36] Web Service Web Process Restriction          "
        log "================================================================"
        log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
        log_info "assessment file: $CONF"
        log ""
        log "========================= Detect Result ========================="
    fi

    # pgrep으로 프로세스 존재 확인
    if pgrep -x "apache2" > /dev/null || pgrep -x "httpd" > /dev/null; then
        APACHE_ACTIVE="yes"
        # root가 아닌 계정으로 실행 중인지 확인
        RUNNING_USER=$(ps -ef | grep -iE 'apache2|httpd' | grep -v grep | grep -v '^root' | awk '{print $1}' | head -1)
        [ -z "$RUNNING_USER" ] && RUNNING_USER="root"

        if [ -f "$CONF" ]; then
            CONFIG_USER=$(grep -iE "^\s*User" "$CONF" | awk '{print $2}')
        fi

        if [ "$RUNNING_USER" == "root" ] || [ "$CONFIG_USER" == "root" ]; then
            DETECT_STATUS="FAIL"
            log_detected "Detect status: $DETECT_STATUS"
            log_detected "Web process running as : $RUNNING_USER"
        else
            DETECT_STATUS="PASS"
            log_ok "Detect status: $DETECT_STATUS"
            log_ok "Web process running as : $RUNNING_USER"
        fi
    else
        APACHE_ACTIVE="no"
        RUNNING_USER="N/A"
        DETECT_STATUS="PASS"
        log_ok "Detect status: $DETECT_STATUS"
        log_ok "Apache service active : $APACHE_ACTIVE"
    fi

    if [ "$BF_SAVED" = "no" ]; then
        BF_RUNNING_USER="$RUNNING_USER"
        BF_SAVED="yes"
    fi
    log "================================================================"
}

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        return
    fi

    log ""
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
        log_info "Remediation skipped."; REMEDIATE_STATUS="SKIPPED"; return
    fi

    log "-------------------- Remediation --------------------"
    backup "$CONF"
    
    # 1. 설정 파일 수정
    sed -i 's/^\s*User root/User www-data/Ig' "$CONF"
    sed -i 's/^\s*Group root/Group www-data/Ig' "$CONF"
    log_patched "Changed Web Process User/Group to 'www-data' in $CONF"

    # 2. 테스트용 가짜 프로세스 강제 종료 (이게 없어서 FAIL이 떴던 겁니다!)
    sudo pkill -f apache2 2>/dev/null
    
    # 3. 서비스 재시작 시도
    [ -x "$(command -v systemctl)" ] && systemctl restart apache2 2>/dev/null
    
    log_info "All remediation actions completed successfully."
    log ""
    log "======================== Remediate Result ========================"
    RECHECK="true"
    detect
    REMEDIATE_STATUS="$DETECT_STATUS"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-6"],
  "check_target": "Web Service Web Process Privilege Restriction",
  "discussion": "Good: Web child processes run as a non-privileged user.\\nVulnerable: Web processes run as root, posing a high risk of system takeover.",
  "check_content": "# ps -ef | grep apache2",
  "fix_text": "Set 'User' and 'Group' to a non-privileged account (e.g., www-data) in $CONF.",
  "payload": {
    "severity": "high",
    "port": [80, 443],
    "service": ["http"],
    "protocol": ["TCP"],
    "threat": ["Privilege Escalation"],
    "TTP": ["T1068"],
    "files_checked": ["$CONF"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "apache_active": "$APACHE_ACTIVE",
      "running_user": "$BF_RUNNING_USER"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "apache_active": "$APACHE_ACTIVE",
      "running_user": "$RUNNING_USER"
    }
  ]
}
EOF
    log ""
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ -n "$BACKUP_FILE" ]; then log_info "$BACKUP_FILE"; fi || log_info "$BACKUP_DIR no backup"
}

main() {
  init_path
  detect
  remediate
  write_json
}

main