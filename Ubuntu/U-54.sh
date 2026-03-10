#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-54.log"
JSON_FILE="$DIR/results/U-54.json"
BACKUP_DIR="$DIR/backup/U-54"
BACKUP_FILE=""
BACKUP_MADE="no"

TMOUT_FILE="/etc/profile.d/tmout.sh"
TMOUT_SET="yes"

MAX_TMOUT=600
TARGET_TMOUT=600

BF_TMOUT_SET=""
BF_TMOUT_VALUE="not_set"
BF_FILE_EXISTS="no"
BF_EXPORT_CONFIGURED="no"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")"
}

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
        BACKUP_MADE="yes"
    else
        log_backup "$src no backup"
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-54] Session Timeout Setting"
    log "============================================================="
    log_info $TS
    log_info "assessment file: $TMOUT_FILE"

    if [ ! -f "$TMOUT_FILE" ]; then
        log_info "tmout.sh not found"
        DETECT_STATUS="FAIL"
        TMOUT_SET="no"
        BF_FILE_EXISTS="no"
    else
        BF_FILE_EXISTS="yes"
    fi

    if [[ "$DETECT_STATUS" == "PASS" ]]; then
        local parsed TMOUT_VAL EXPORT_FLAG
        parsed="$(awk '
        BEGIN { v=""; ex=0 }
        {
        line=$0
        sub(/#.*/, "", line)  # 주석 제거

        # TMOUT 값 추출 (export TMOUT=숫자 포함)
        if (line ~ /(^|[;[:space:]])(export[[:space:]]+)?TMOUT[[:space:]]*=/) {
            tmp=line
            sub(/^.*TMOUT[[:space:]]*=[[:space:]]*/, "", tmp)
            if (match(tmp, /^[0-9]+/)) v=substr(tmp, RSTART, RLENGTH)
        }

        # export 여부
        if (line ~ /(^|[;[:space:]])export[[:space:]]+TMOUT([;[:space:]]|$)/) ex=1
        if (line ~ /(^|[;[:space:]])export[[:space:]]+TMOUT[[:space:]]*=[[:space:]]*[0-9]+([;[:space:]]|$)/) ex=1
        }
        END { printf("TMOUT=%s\nEXPORT=%d\n", v, ex) }
        ' "$TMOUT_FILE")"

        TMOUT_VAL="$(printf "%s\n" "$parsed" | awk -F= '$1=="TMOUT"{print $2}')"
        EXPORT_FLAG="$(printf "%s\n" "$parsed" | awk -F= '$1=="EXPORT"{print $2}')"

         if [ -z "$TMOUT_VAL" ]; then
            log_info "FAIL|TMOUT not set|TMOUT=N/A|EXPORT=$EXPORT_FLAG"
            DETECT_STATUS="FAIL"
            TMOUT_SET="no"
            BF_TMOUT_VALUE="not_set"
        else
            BF_TMOUT_VALUE="$TMOUT_VAL"
            if [ "$TMOUT_VAL" -eq 0 ] || [ "$TMOUT_VAL" -gt "$MAX_TMOUT" ]; then
                log_info "FAIL|TMOUT out of allowed range (1~$MAX_TMOUT)|TMOUT=$TMOUT_VAL|EXPORT=$EXPORT_FLAG"
                DETECT_STATUS="FAIL"
                TMOUT_SET="no"
            fi
        fi

        [ "$EXPORT_FLAG" -eq 1 ] && BF_EXPORT_CONFIGURED="yes" || BF_EXPORT_CONFIGURED="no"

        if [[ "$DETECT_STATUS" == "PASS" ]] && [ "$EXPORT_FLAG" -ne 1 ]; then
            log_info "FAIL|export TMOUT not configured|TMOUT=$TMOUT_VAL|EXPORT=0"
            DETECT_STATUS="FAIL"
            TMOUT_SET="no"
        fi
    fi

    BF_TMOUT_SET=$TMOUT_SET
    log "\n======================= Detect Result ======================="
    if [[ "$DETECT_STATUS" == "FAIL" ]]; then
        log_detected "Detect status: $DETECT_STATUS"
        log_detected "Session timeout setting: $TMOUT_SET"
    else
        log_ok "Detect status: $DETECT_STATUS"
        log_ok "Session timeout setting: $TMOUT_SET"
    fi
    log "=============================================================\n"
}

remediate() {
    DO_REMEDIATE="no"

    if [ "$DETECT_STATUS" == "PASS" ]; then
        log_info "Not vulnerable. Remediation skipped."
        REMEDIATE_STATUS="PASS"
        return
    fi

    ## 조치 여부 묻기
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

    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"
        log "\n===================== Remediate Result ======================"
        log_info "Remediate Status: $REMEDIATE_STATUS"
        log_info "Session timeout setting: $TMOUT_SET"
        log "=============================================================\n"
        return
    fi

    backup $TMOUT_FILE
    if [ ! -d /etc/profile.d ]; then
        if ! mkdir -p /etc/profile.d; then
            log_error "failed to create /etc/profile.d"
            REMEDIATE_STATUS="FAIL"
            return
        fi
    fi
    
    chown root:root /etc/profile.d 2>/dev/null || true
    chmod 0755 /etc/profile.d 2>/dev/null || true
    cat > "$TMOUT_FILE" <<EOF
case $- in
  *i*) ;;
  *) return ;;
esac

TMOUT=${TARGET_TMOUT}
export TMOUT
EOF
    if [ $? -ne 0 ]; then
        REMEDIATE_STATUS="FAIL"
        log_error "Failed to write $TMOUT_FILE"
        return
    else
        chown root:root "$TMOUT_FILE" 2>/dev/null || true
        chmod 0644 "$TMOUT_FILE" 2>/dev/null || true
        REMEDIATE_STATUS="PASS"
        TMOUT_SET="yes"
        log_patched "created/updated tmout.sh (TMOUT=${TARGET_TMOUT}, export enabled)"
    fi

    log "\n===================== Remediate Result ======================"
    if [[ "$REMEDIATE_STATUS" == "FAIL" ]]; then
        log_detected "Remediate status: $REMEDIATE_STATUS"
        log_detected "Session timeout setting: $TMOUT_SET"
    else
        log_ok "Remediate status: $REMEDIATE_STATUS"
        log_ok "Session timeout setting: $TMOUT_SET"
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["CM-7"],
  "check_target": "Session Timeout Setting",
  "discussion": "Compliant (good): Session timeout is set to 600 seconds (10 minutes) or less. Vulnerable: Session timeout is not set to 600 seconds (10 minutes) or less.",
  "check_content": "#cat /etc/profile(.profile) TMOUT=600 export TMOUT",
  "fix_text": "Configure session timeout to disconnect after 600 seconds of inactivity.",
  "payload": {
    "severity": "low",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": [],
    "TTP": [],
    "files_checked": ["$TMOUT_FILE"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "file_exists": "$BF_FILE_EXISTS",
      "tmout_value": "$BF_TMOUT_VALUE",
      "export_configured": "$BF_EXPORT_CONFIGURED",
      "max_allowed": $MAX_TMOUT
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "tmout_configured": "$TMOUT_SET"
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
    log_info "Log:    $LOG_FILE"
    log_info "Result: $JSON_FILE"
    [ "$BACKUP_MADE" = "yes" ] && log_info "Backup: $BACKUP_FILE" || true
}

main