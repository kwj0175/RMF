#!/bin/bash

# -------------------------------------------------------------------------
# 1) 사용 변수/경로 지정 
# -------------------------------------------------------------------------
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-16.log"
JSON_FILE="$DIR/results/U-16.json"
BACKUP_DIR="$DIR/backup/U-16"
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
    echo "            [U-16] /dev Device File Integrity Check"
    echo "========================================================================"
    log_info "$TS"
    log_info "assessment target: Invalid files in /dev"

    # /dev/shm 등 정상적인 파일이 존재할 수 있는 경로는 제외하고 일반 파일(-type f) 탐색
    mapfile -t BF_ITEMS < <(find /dev -path "/dev/shm/*" -prune -o -type f -print 2>/dev/null || true)

    local vuln_count="${#BF_ITEMS[@]}"
    local details=""
    for f in "${BF_ITEMS[@]}"; do
        details="${details}${f} "
    done

    if [ "$vuln_count" -eq 0 ]; then
        DETECT_STATUS="PASS"
    else
        DETECT_STATUS="FAIL"
        log_info "Invalid device files detected (Non-device files in /dev)."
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
                    rm -f "$f" && log_patched "Deleted suspicious file: $f"
                fi
            done
            # 재검증 시에도 동일한 예외 경로 적용
            local -a remaining=()
            mapfile -t remaining < <(find /dev -path "/dev/shm/*" -prune -o -type f -print 2>/dev/null || true)
            if [ "${#remaining[@]}" -eq 0 ]; then
                REMEDIATE_STATUS="PASS"; AF_DETAILS="NONE"
                log_info "All invalid files in /dev have been removed."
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
    "control_family": ["AC-6", "CM-6"],
    "check_target": "Checking for non-existent device files in /dev",
    "discussion": "Good: All files in /dev are valid device files. Vulnerable: Normal files exist in /dev, potentially hiding rootkits.",
    "check_content": "Scan for files in /dev that are not character or block devices",
    "fix_text": "Step 1) Find non-device files: find /dev -type f\nStep 2) Remove suspicious files: rm <file>",
    "payload": {
        "severity": "high",
        "service": ["File System Integrity"],
        "threat": ["Rootkit hiding", "Unauthorized system modification"],
        "files_checked": ["/dev directory contents"]
    },
    "results": [
        { "phase": "detect", "status": "$DETECT_STATUS", "BF_found_count": $BF_FOUND_COUNT, "BF_invalid_dev_files": "$BF_DETAILS" },
        { "phase": "remediate", "status": "$REMEDIATE_STATUS", "AF_remaining_files": "$AF_DETAILS" }
    ]
}
EOF
}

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