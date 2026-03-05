#!/bin/bash

# -------------------------------------------------------------------------
# 사용 변수/경로 지정
# -------------------------------------------------------------------------
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-16.log"
JSON_FILE="$DIR/results/U-16.json"
BACKUP_DIR="$DIR/backup/U-16"
BACKUP_FILE=""

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"
BF_ITEMS=()
BF_FOUND_COUNT=0
BF_DETAILS="NONE"
AF_ITEMS=()
AF_FOUND_COUNT=0
AF_DETAILS="NONE"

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
log_backup() { echo -e "\033[37m[BACKUP] $*\033[0m"; log_file "[BACKUP] $*"; }
log_patched() { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup() {
    local src="$1"
    local ts bname
    ts=$(date '+%Y%m%d_%H%M%S')
    bname="$(basename "$src").${ts}.bak"
    BACKUP_FILE="$BACKUP_DIR/$bname"
    if [ -f "$src" ]; then
        cp -p -- "$src" "$BACKUP_FILE"
        log_backup "$src -> $bname"
    fi
}

scan_dev() {
    # /dev/shm 하위는 정상 일반 파일이 존재할 수 있으므로 제외
    mapfile -t "$1" < <(find /dev -path "/dev/shm/*" -prune -o -type f -print 2>/dev/null || true)
}

# -------------------------------------------------------------------------
# 점검 로직
# -------------------------------------------------------------------------
detect() {
    log "========================================================================"
    log "            [U-16] /dev Device File Integrity Check"
    log "========================================================================"
    log_info "$TS"
    log_info "assessment target: Non-device regular files in /dev"

    scan_dev BF_ITEMS
    BF_FOUND_COUNT="${#BF_ITEMS[@]}"
    local details=""
    for f in "${BF_ITEMS[@]}"; do details="${details}${f} "; done
    BF_DETAILS="${details% }"

    log "========================== Detect Result =========================="
    if [ "$BF_FOUND_COUNT" -eq 0 ]; then
        DETECT_STATUS="PASS"
        log_ok "Detect Status: PASS"
        log_ok "invalid_dev_files: NONE"
    else
        DETECT_STATUS="FAIL"
        log_detected "Detect Status: FAIL"
        log_detected "found_count: $BF_FOUND_COUNT"
        for f in "${BF_ITEMS[@]}"; do
            log_detected "  $f"
        done
    fi
}

# -------------------------------------------------------------------------
# 조치 로직
# -------------------------------------------------------------------------
remediate() {
    local answer
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then answer="y"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then answer="n"
    else
        read -rp "Proceed with remediation? (Y/n): " answer
    fi
    log_file "[INFO] Proceed with remediation? (Y/n): $answer"

    case "$answer" in
        [Yy]|"")
            for f in "${BF_ITEMS[@]}"; do
                [ -n "$f" ] || continue
                [ -f "$f" ] || continue
                backup "$f"
                rm -f "$f" && log_patched "Deleted: $f"
            done

            scan_dev AF_ITEMS
            AF_FOUND_COUNT="${#AF_ITEMS[@]}"
            local af_details=""
            for f in "${AF_ITEMS[@]}"; do af_details="${af_details}${f} "; done
            AF_DETAILS="${af_details% }"

            log "========================= Remediate Result ========================="
            if [ "$AF_FOUND_COUNT" -eq 0 ]; then
                REMEDIATE_STATUS="PASS"
                AF_DETAILS="NONE"
                log_ok "Remediate Status: PASS"
                log_ok "invalid_dev_files: NONE"
            else
                REMEDIATE_STATUS="FAIL"
                log_detected "Remediate Status: FAIL"
                for f in "${AF_ITEMS[@]}"; do
                    log_detected "  $f"
                done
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
build_json_array() {
    local -n arr=$1
    local out="[" first=1
    for f in "${arr[@]}"; do
        [ "$first" -eq 1 ] && first=0 || out="${out},"
        out="${out}\"${f}\""
    done
    printf '%s' "${out}]"
}

write_json() {
    local bf_list af_list
    bf_list="$(build_json_array BF_ITEMS)"
    af_list="$(build_json_array AF_ITEMS)"

    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6", "CM-6"],
    "check_target": "Non-existent device file inspection in /dev",
    "discussion": "Good: All files in /dev are valid device files (character/block), or non-device files have been removed.\\nVulnerable: Regular files without device numbers exist in /dev, potentially indicating a rootkit.",
    "check_content": "find /dev -path '/dev/shm/*' -prune -o -type f -print",
    "fix_text": "Remove regular files found in /dev:\\n  rm <file>\\n(Regular files in /dev have no major/minor device numbers and are not legitimate device files)",
    "payload": {
        "severity": "high",
        "port": [],
        "service": ["File System Integrity"],
        "protocol": [],
        "threat": ["Rootkit hiding", "Unauthorized system modification"],
        "TTP": ["T1014", "T1036"],
        "files_checked": ["/dev"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "found_count": $BF_FOUND_COUNT,
            "invalid_dev_files": $bf_list
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "found_count": $AF_FOUND_COUNT,
            "invalid_dev_files": $af_list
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
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        remediate
    else
        REMEDIATE_STATUS="PASS"
        AF_DETAILS="NONE"
        AF_FOUND_COUNT=0
    fi
    write_json

    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ -n "$BACKUP_FILE" ] && [ -f "$BACKUP_FILE" ]; then
        log_info "$BACKUP_FILE"
    fi
}

main
