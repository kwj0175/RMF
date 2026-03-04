#!/bin/bash

# -------------------------------------------------------------------------
# 사용 변수/경로 지정 
# -------------------------------------------------------------------------
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-15.log"
JSON_FILE="$DIR/results/U-15.json"
BACKUP_DIR="$DIR/backup/U-15"
BACKUP_FILE_PATH="" 

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
BF_DETAILS="NONE"
AF_DETAILS="NONE"
BF_ITEMS=()
BF_FOUND_COUNT=0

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
    local bname="$(basename "$src").${ts}.bak"
    BACKUP_FILE_PATH="$BACKUP_DIR/$bname"
    if [ -f "$src" ]; then
        cp -p -- "$src" "$BACKUP_FILE_PATH"
        log_backup "$src -> $bname"
    fi
}

# -------------------------------------------------------------------------
# 점검 로직
# -------------------------------------------------------------------------
detect() {
    echo "========================================================================"
    echo "                  [U-15] Linux Security Assessment"
    echo "========================================================================"
    log_info "$TS"
    log_info "assessment file: World-Writable Files"

    mapfile -t BF_ITEMS < <(
        find / -xdev \( -path "$BACKUP_DIR" -o -path "$DIR/logs" -o -path "$DIR/results" \) -prune \
            -o -type f -perm -2 -print 2>/dev/null \
        | grep -vE '(/proc|/sys|/dev|/run|/var/lib/docker)' || true
    )

    local vuln_count="${#BF_ITEMS[@]}"
    local details=""
    for f in "${BF_ITEMS[@]}"; do
        details="${details}${f} "
    done

    if [ "$vuln_count" -eq 0 ]; then
        DETECT_STATUS="PASS"
    else
        DETECT_STATUS="FAIL"
        log_info "World-writable files detected."
    fi
    BF_DETAILS="${details% }"
    BF_FOUND_COUNT=$vuln_count 

    log "========================== Detect Result =========================="
    if [ "$DETECT_STATUS" == "PASS" ]; then
        log_ok "Detect Status: $DETECT_STATUS"
        log_ok "Insecure Files: NONE"
    else
        log_detected "Detect Status: $DETECT_STATUS"
        log_detected "Insecure Files: $BF_DETAILS"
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
            read -rp "Proceed with remediation? (Y/n):" answer
        fi
        case "$answer" in [Yy]|"")
            for f in "${BF_ITEMS[@]}"; do
                [ -n "$f" ] || continue
                if [ -f "$f" ]; then
                    backup "$f"
                    chmod o-w "$f" && log_patched "Removed Other-Write bit: $f"
                fi
            done
            local -a remaining=()
            mapfile -t remaining < <(
                find / -xdev \( -path "$BACKUP_DIR" -o -path "$DIR/logs" -o -path "$DIR/results" \) -prune \
                    -o -type f -perm -2 -print 2>/dev/null \
                | grep -vE '(/proc|/sys|/dev|/run|/var/lib/docker)' || true
            )
            if [ "${#remaining[@]}" -eq 0 ]; then
                REMEDIATE_STATUS="PASS"; AF_DETAILS="NONE"
                log_info "All world-writable permissions have been removed."
            else
                REMEDIATE_STATUS="FAIL"; AF_DETAILS="${remaining[*]}"
            fi
            ;;
        *) REMEDIATE_STATUS="SKIPPED"; AF_DETAILS="$BF_DETAILS"; log_info "Remediation skipped by user request."; ;;
        esac
    fi

    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log "========================= Remediate Result ========================="
        if [ "$REMEDIATE_STATUS" == "PASS" ]; then
            log_ok "Remediate Status: $REMEDIATE_STATUS"
            log_ok "Remaining Vulnerable Files: NONE"
        else
            log_error "Remediate Status: $REMEDIATE_STATUS"
            log_error "Remaining Vulnerable Files: $AF_DETAILS"
        fi
    fi
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    [ -n "$BACKUP_FILE_PATH" ] && log_info "Backup dir: $BACKUP_DIR" || log_info "No backup created"
}

# -------------------------------------------------------------------------
# 결과 저장 (JSON)
# -------------------------------------------------------------------------
write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-12", "AC-11"],
    "check_target": "World-writable file restriction",
    "discussion": "Good: No files are world-writable. Vulnerable: Files exist with world-writable permissions, allowing unauthorized modification.",
    "check_content": "Scan for files with Other-Write(2) permission across the system",
    "fix_text": "Step 1) Find world-writable files\nStep 2) Remove Other-Write permission: # chmod o-w <file>",
    "payload": {
        "severity": "high",
        "port": [],
        "service": ["File System"],
        "protocol": [],
        "threat": ["Unauthorized modification", "Malicious code execution"],
        "TTP": ["T1543", "T1210"],
        "files_checked": ["All local files excluding virtual filesystems"]
    },
    "results": [
        { "phase": "detect", "status": "$DETECT_STATUS", "BF_found_count": $BF_FOUND_COUNT, "BF_world_writable_files": "$BF_DETAILS" },
        { "phase": "remediate", "status": "$REMEDIATE_STATUS", "AF_remaining_files": "$AF_DETAILS" }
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