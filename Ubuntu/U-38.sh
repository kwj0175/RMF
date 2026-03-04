#!/bin/bash
# U-38: 웹서비스 불필요한 파일 제거

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-38.log"
JSON_FILE="$DIR/results/U-38.json"
BACKUP_DIR="$DIR/backup/U-38"

# 점검 대상 루트 및 디렉토리 목록
WEB_ROOT="/var/www/html"
TARGET_DIRS="manual manual-2.4 samples icons docs"

APACHE_ACTIVE="no"
UNNECESSARY_FILES="none"
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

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
    name="${base}.${ts}.tar.gz"
    BACKUP_FILE="$BACKUP_DIR/$name"

    if [ -d "$src" ]; then
        tar czf "$BACKUP_FILE" -C "$(dirname "$src")" "$base" 2>/dev/null
        log_backup "$src -> $name"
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
    log "================================================================"
    log "           [U-38] Remove Unnecessary Web Service Files          "
    log "================================================================"
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    log_info "assessment root: $WEB_ROOT"
    log ""
    log "========================= Detect Result ========================="

    if pgrep -x "apache2" > /dev/null; then
        APACHE_ACTIVE="yes"
        FOUND_LIST=""
        for d in $TARGET_DIRS; do
            if [ -d "$WEB_ROOT/$d" ]; then
                FOUND_LIST="$FOUND_LIST $d"
            fi
        done

        if [ -n "$FOUND_LIST" ]; then
            UNNECESSARY_FILES=$(echo "$FOUND_LIST" | sed 's/^ //')
            DETECT_STATUS="FAIL"
            MSG="Found unnecessary directories: $UNNECESSARY_FILES"
        else
            UNNECESSARY_FILES="None"
            DETECT_STATUS="PASS"
            MSG="No unnecessary files found"
        fi
    else
        APACHE_ACTIVE="no"
        UNNECESSARY_FILES="N/A"
        DETECT_STATUS="PASS"
        MSG="Apache service is not active"
    fi

    if [ "$DETECT_STATUS" = "PASS" ]; then
        log_ok "Detect status: PASS"
        log_ok "$MSG"
    else
        log_detected "Detect status: FAIL"
        log_detected "$MSG"
    fi
    log "================================================================="
}

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        return 0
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

    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Skipped."
        REMEDIATE_STATUS="FAIL"
        return 0
    fi

    # 발견된 디렉토리 백업 및 삭제
    for d in $UNNECESSARY_FILES; do
        if [ -d "$WEB_ROOT/$d" ]; then
            backup "$WEB_ROOT/$d"
            rm -rf "$WEB_ROOT/$d"
            log_patched "Removed directory: $WEB_ROOT/$d"
        fi
    done

    log_info "All remediation actions completed successfully."
    log ""
    log "======================== Remediate Result ========================"

    # 재점검
    REMAINING_LIST=""
    for d in $TARGET_DIRS; do
        if [ -d "$WEB_ROOT/$d" ]; then
            REMAINING_LIST="$REMAINING_LIST $d"
        fi
    done

    if [ -n "$REMAINING_LIST" ]; then
        REMEDIATE_STATUS="FAIL"
        FINAL_MSG="Still exists: $REMAINING_LIST"
    else
        REMEDIATE_STATUS="PASS"
        FINAL_MSG="All unnecessary files removed"
    fi

    if [ "$REMEDIATE_STATUS" = "PASS" ]; then
        log_ok "Remediate status: PASS"
        log_ok "$FINAL_MSG"
    else
        log_detected "Remediate status: FAIL"
        log_detected "$FINAL_MSG"
    fi
    log "=================================================================="
}

write_json() {
    # JSON 값 결정
    local detect_val=""
    local remediate_val=""

    if [ "$DETECT_STATUS" == "FAIL" ]; then
        detect_val="$UNNECESSARY_FILES"
    else
        detect_val="None"
    fi

    if [ "$REMEDIATE_STATUS" == "PASS" ]; then
        remediate_val="Removed"
    elif [ "$DETECT_STATUS" == "PASS" ]; then
        remediate_val="None"
    else
        remediate_val="Not Removed"
    fi

    cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["AC-6", "CM-6"],
  "check_target": "Remove Unnecessary Web Files",
  "discussion": "Good: Unnecessary files (manual, samples) are removed.\\nVulnerable: Default files are present, exposing version info or vulnerabilities.",
  "check_content": "# ls -d $WEB_ROOT/{manual,samples,docs} ...",
  "fix_text": "Step 1) Check for default directories in $WEB_ROOT.\\nStep 2) Remove unnecessary directories (e.g., manual, samples).",
  "payload": {
    "severity": "medium",
    "port": [80, 443],
    "service": ["apache2"],
    "protocol": ["TCP"],
    "threat": ["Information Leakage"],
    "TTP": ["T1083"],
    "files_checked": ["$WEB_ROOT"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "apache_active": "$APACHE_ACTIVE",
      "unnecessary_files": "$detect_val"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "apache_active": "$APACHE_ACTIVE",
      "unnecessary_files": "$remediate_val"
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