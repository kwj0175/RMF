#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-19.log"
JSON_FILE="$DIR/results/U-19.json"
BACKUP_DIR="$DIR/backup/U-19"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"

INETD_CONF="/etc/inetd.conf"
XINETD_FINGER="/etc/xinetd.d/finger"

BF_INETD_ACTIVE="no"
BF_XINETD_ACTIVE="no"
AF_INETD_ACTIVE="no"
AF_XINETD_ACTIVE="no"
BACKUP_MADE="no"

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

check_finger() {
    local _inetd_var="$1"
    local _xinetd_var="$2"

    # inetd.conf: 주석 아닌 finger 항목
    if [ -f "$INETD_CONF" ] && grep -qE '^[[:space:]]*finger' "$INETD_CONF"; then
        printf -v "$_inetd_var" "yes"
    else
        printf -v "$_inetd_var" "no"
    fi

    # xinetd.d/finger: disable = no
    if [ -f "$XINETD_FINGER" ] && grep -qiE '^[[:space:]]*disable[[:space:]]*=[[:space:]]*no' "$XINETD_FINGER"; then
        printf -v "$_xinetd_var" "yes"
    else
        printf -v "$_xinetd_var" "no"
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-19] Finger Service Deactivation"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target files: $INETD_CONF, $XINETD_FINGER"

    check_finger BF_INETD_ACTIVE BF_XINETD_ACTIVE

    if [ "$BF_INETD_ACTIVE" = "yes" ]; then
        DETECT_STATUS="FAIL"
        log_detected "finger entry found (active) in $INETD_CONF"
    fi

    if [ "$BF_XINETD_ACTIVE" = "yes" ]; then
        DETECT_STATUS="FAIL"
        log_detected "finger service is enabled (disable = no) in $XINETD_FINGER"
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "Finger service is active. Must be disabled."
    else
        log_ok "Detect status: PASS"
        log_ok "Finger service is not active."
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

    # inetd 조치: finger 라인 주석 처리
    if [ "$BF_INETD_ACTIVE" = "yes" ]; then
        backup "$INETD_CONF"
        sed -i -E 's/^([[:space:]]*finger)/#\1/' "$INETD_CONF"
        log_patched "Commented out finger entry in $INETD_CONF"
        if pgrep -x inetd > /dev/null 2>&1; then
            pkill -HUP inetd
            log_info "Sent HUP signal to inetd"
        fi
    fi

    # xinetd 조치: disable = yes 로 변경
    if [ "$BF_XINETD_ACTIVE" = "yes" ]; then
        backup "$XINETD_FINGER"
        sed -i -E 's/^([[:space:]]*)disable[[:space:]]*=[[:space:]]*no/\1disable = yes/gi' "$XINETD_FINGER"
        log_patched "Set disable = yes in $XINETD_FINGER"
        if systemctl is-active --quiet xinetd 2>/dev/null; then
            systemctl restart xinetd
            log_info "Restarted xinetd"
        elif command -v service > /dev/null 2>&1; then
            service xinetd restart 2>/dev/null
            log_info "Restarted xinetd via service"
        fi
    fi

    # 조치 후 재검증
    check_finger AF_INETD_ACTIVE AF_XINETD_ACTIVE

    if [ "$AF_INETD_ACTIVE" = "no" ] && [ "$AF_XINETD_ACTIVE" = "no" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "Finger service has been successfully disabled."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        [ "$AF_INETD_ACTIVE" = "yes" ] && log_detected "finger still active in $INETD_CONF"
        [ "$AF_XINETD_ACTIVE" = "yes" ] && log_detected "finger still enabled in $XINETD_FINGER"
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["CM-7"],
    "check_target": "Finger service activation status (inetd/xinetd)",
    "discussion": "Good: Finger service is commented out in /etc/inetd.conf or set to 'disable = yes' in /etc/xinetd.d/finger.\\nVulnerable: Finger service is active, exposing system user information (login name, full name, idle time, etc.) to the network.",
    "check_content": "grep -E '^[[:space:]]*finger' /etc/inetd.conf\\ngrep -iE 'disable[[:space:]]*=[[:space:]]*no' /etc/xinetd.d/finger",
    "fix_text": "inetd) Comment out finger line in /etc/inetd.conf, then restart inetd\\nxinetd) Set 'disable = yes' in /etc/xinetd.d/finger, then restart xinetd",
    "payload": {
        "severity": "high",
        "port": [79],
        "service": ["finger"],
        "protocol": ["TCP"],
        "threat": ["Information Disclosure", "User Enumeration"],
        "TTP": ["T1592", "T1589"],
        "files_checked": ["$INETD_CONF", "$XINETD_FINGER"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "inetd_finger_active": "$BF_INETD_ACTIVE",
            "xinetd_finger_active": "$BF_XINETD_ACTIVE"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "inetd_finger_active": "$AF_INETD_ACTIVE",
            "xinetd_finger_active": "$AF_XINETD_ACTIVE"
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
