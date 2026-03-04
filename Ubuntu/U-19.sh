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

DETECTED_FILES=""
BF_INETD_ACTIVE="no"
BF_XINETD_ACTIVE="no"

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
    log "\t\t[U-19] Finger service deactivation"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target files: $INETD_CONF, $XINETD_FINGER"

    # 1. inetd.conf 점검 (주석 처리되지 않은 finger 확인)
    if [ -f "$INETD_CONF" ]; then
        if grep -qE "^[[:space:]]*finger" "$INETD_CONF"; then
            DETECT_STATUS="FAIL"
            BF_INETD_ACTIVE="yes"
            DETECTED_FILES="$DETECTED_FILES $INETD_CONF"
        fi
    fi

    # 2. xinetd.d/finger 점검 (disable = no 확인)
    if [ -f "$XINETD_FINGER" ]; then
        if grep -qiE "^[[:space:]]*disable[[:space:]]*=[[:space:]]*no" "$XINETD_FINGER"; then
            DETECT_STATUS="FAIL"
            BF_XINETD_ACTIVE="yes"
            DETECTED_FILES="$DETECTED_FILES $XINETD_FINGER"
        fi
    fi

    log "\n======================= Detect Result ======================="
    if [[ "$DETECT_STATUS" == "FAIL" ]]; then
        log_detected "Detect status: $DETECT_STATUS"
        log_detected "Detected vulnerable files:$DETECTED_FILES"
    else
        log_ok "Detect status: $DETECT_STATUS"
        log_ok "No vulnerable Finger services detected."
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
        return
    fi

    log "\n===================== Remediate Result ======================"
    
    # inetd 조치
    if [[ "$DETECTED_FILES" == *"$INETD_CONF"* ]]; then
        backup "$INETD_CONF"
        sed -i 's/^[[:space:]]*finger/#finger/g' "$INETD_CONF"
        log_patched "Commented out finger service in $INETD_CONF"
        # Legacy daemon restart
        if pgrep inetd > /dev/null; then
            pkill -HUP inetd
            log_info "Restarted inetd service"
        fi
    fi

    # xinetd 조치
    if [[ "$DETECTED_FILES" == *"$XINETD_FINGER"* ]]; then
        backup "$XINETD_FINGER"
        sed -i 's/^[[:space:]]*disable[[:space:]]*=[[:space:]]*no/disable = yes/gi' "$XINETD_FINGER"
        log_patched "Set disable = yes in $XINETD_FINGER"
        # xinetd daemon restart
        if command -v systemctl >/dev/null 2>&1; then
            systemctl restart xinetd 2>/dev/null
            log_info "Restarted xinetd via systemctl"
        elif command -v service >/dev/null 2>&1; then
            service xinetd restart 2>/dev/null
            log_info "Restarted xinetd via service command"
        fi
    fi

    REMEDIATE_STATUS="PASS"
    log_ok "Remediate status: $REMEDIATE_STATUS"
    log_ok "Finger service has been successfully disabled."
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6", "SC-28"],
    "check_target": "Finger Service",
    "discussion": "Finger protocol provides system user information to the network.",
    "check_content": "Check if finger service is disabled in inetd/xinetd",
    "fix_text": "Disable finger service in daemon configuration and restart service",
    "payload": {
        "severity": "high",
        "port": [79],
        "service": ["finger"],
        "protocol": ["TCP"],
        "threat": ["Information Disclosure", "OSINT"],
        "TTP": ["Reconnaissance"],
        "files_checked": ["$INETD_CONF", "$XINETD_FINGER"]
    },
    "results": [
        {
        "phase": "detect",
        "status": "$DETECT_STATUS",
        "BF_inetd_finger_active": "$BF_INETD_ACTIVE",
        "BF_xinetd_finger_active": "$BF_XINETD_ACTIVE",
        "BF_detected_files": "$DETECTED_FILES"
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
