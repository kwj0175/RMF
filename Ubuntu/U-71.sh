#!/bin/bash
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-71.log"
JSON_FILE="$DIR/results/U-71.json"
BACKUP_DIR="$DIR/backup/U-71"

APACHE_ACTIVE="no"
TOKEN_SET="no"
SIGNATURE_SET="no"
TARGET_FILE="/etc/apache2/conf-enabled/security.conf"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"

init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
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
  else
      log_backup "$src no backup"
  fi
}

detect() {
    log "============================================================="
    log "\t\t[U-71] Hiding Apache Web Service Information"
    log "============================================================="
    log_info $TS
    log_info "assessment file: $TARGET_FILE"

    if pgrep -x "apache2" > /dev/null || pgrep -x "httpd" > /dev/null; then
        APACHE_ACTIVE="yes"
    fi

    ## Apache 서비스 활성화 시 설정 파일 점검
    if [ "$APACHE_ACTIVE" = "yes" ]; then
        if [ -r "$TARGET_FILE" ]; then
            # 1. ServerTokens Prod 설정 확인 (주석 제외)
            if grep -Eq '^[[:space:]]*ServerTokens[[:space:]]+Prod([[:space:]]*$|[[:space:]]*#)' "$TARGET_FILE"; then
                TOKEN_SET="yes"
            fi
            # 2. ServerSignature Off 설정 확인 (주석 제외)
            if grep -Eq '^[[:space:]]*ServerSignature[[:space:]]+Off([[:space:]]*$|[[:space:]]*#)' "$TARGET_FILE"; then
                SIGNATURE_SET="yes"
            fi
        else
            log_error "$TARGET_FILE not found"
        fi
    else
        TOKEN_SET="N/A" # Not Applicable
        SIGNATURE_SET="N/A" # Not Applicable
    fi

    if [ "$TOKEN_SET" = "no" ] || [ "$SIGNATURE_SET" = "no" ]; then
        DETECT_STATUS="FAIL"
    fi

    BF_TOKEN_SET=$TOKEN_SET
    BF_SIGNATURE_SET=$SIGNATURE_SET

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "PASS" ]; then
        log_ok "Detect Status: $DETECT_STATUS"
        log_info "Apache_active: $APACHE_ACTIVE"
        log_ok "ServerTokens Prod set: $TOKEN_SET"
        log_ok "ServerSignature off set: $SIGNATURE_SET"
    else
        log_detected "Detect Status: $DETECT_STATUS"
        log_info "Apache_active: $APACHE_ACTIVE"
        if [ "$TOKEN_SET" = "yes" ]; then
            log_ok "ServerTokens Prod set: $TOKEN_SET"
        else
            log_detected "ServerTokens Prod set: $TOKEN_SET"
        fi
        if [ "$SIGNATURE_SET" = "yes" ]; then
            log_ok "ServerSignature off set: $SIGNATURE_SET"
        else
            log_detected "ServerSignature off set: $SIGNATURE_SET"
        fi
    fi
    log "=============================================================\n"
}

remediate() {
    if [ "$DETECT_STATUS" != "FAIL" ]; then
        log_info "Not vulnerable. Remediation skipped."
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
            *)       DO_REMEDIATE="no" ;;
        esac
    fi

    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"
        TOKEN_SET="$BF_TOKEN_SET"
        SIGNATURE_SET="$BF_SIGNATURE_SET"
        return
    fi

    backup "$TARGET_FILE"

    if [ "$TOKEN_SET" = "no" ]; then
        if grep -Eq '^[[:space:]]*ServerTokens' "$TARGET_FILE"; then
            sed -i -E 's|^([[:space:]]*ServerTokens[[:space:]]+).*|\1Prod|' "$TARGET_FILE"
            log_patched "$TARGET_FILE: Set ServerTokens Prod"
        else
            echo "ServerTokens Prod" >> "$TARGET_FILE"
            log_patched "$TARGET_FILE: Add ServerTokens Prod"
        fi
        if grep -Eq '^[[:space:]]*ServerTokens[[:space:]]+Prod([[:space:]]*$|[[:space:]]*#)' "$TARGET_FILE"; then
            TOKEN_SET="yes"
        fi
    fi
            
    if [ "$SIGNATURE_SET" = "no" ]; then
        if grep -Eq '^[[:space:]]*ServerSignature' "$TARGET_FILE"; then
            sed -i -E 's|^([[:space:]]*ServerSignature[[:space:]]+).*|\1Off|' "$TARGET_FILE"
            log_patched "$TARGET_FILE: Set ServerSignature Off"
        else
            echo "ServerSignature Off" >> "$TARGET_FILE"
            log_patched "$TARGET_FILE: Add ServerSignature Off"
        fi

        if grep -Eq '^[[:space:]]*ServerSignature[[:space:]]+Off([[:space:]]*$|[[:space:]]*#)' "$TARGET_FILE"; then
            SIGNATURE_SET="yes"
        fi
    fi

    if [ "$TOKEN_SET" = "yes" ] && [ "$SIGNATURE_SET" = "yes" ]; then
        REMEDIATE_STATUS="PASS"
    else
        REMEDIATE_STATUS="FAIL"
        log_error "Failed to remediate"
    fi

    log "\n===================== Remediate Result ======================"
    if [[ "$REMEDIATE_STATUS" == "FAIL" ]]; then
        log_detected "Remediate status: $REMEDIATE_STATUS"
        log_info "Apache_active: $APACHE_ACTIVE"
        if [ "$TOKEN_SET" = "yes" ]; then
            log_ok "ServerTokens Prod set: $TOKEN_SET"
        else
            log_detected "ServerTokens Prod set: $TOKEN_SET"
        fi
        if [ "$SIGNATURE_SET" = "yes" ]; then
            log_ok "ServerSignature off set: $SIGNATURE_SET"
        else
            log_detected "ServerSignature off set: $SIGNATURE_SET"
        fi
    else
        log_ok "Remediate status: $REMEDIATE_STATUS"
        log_info "Apache_active: $APACHE_ACTIVE"
        log_ok "ServerTokens Prod set: $TOKEN_SET"
        log_ok "ServerSignature off set: $SIGNATURE_SET"
    fi
    log "=============================================================\n"

    log_info $LOG_FILE
    log_info $JSON_FILE
    log_info $BACKUP_FILE
}

write_json() {
cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["SI-11"],
    "check_target": "Hiding Apache Web Service Information",
    "discussion": "Good: If ServerTokens Prod and ServerSignature are set to Off Vulnerable: If ServerTokens Prod and ServerSignature are not set to Off",
    "check_content": "Set the Prod option in the ServerTokens directive and the Off option in the ServerSignature directive",
    "fix_text": "Step 1) Open the /[Apache_home]/conf/httpd.conf file using the vi editor. #vi /[Apache_home]/conf/httpd.conf Step 2) Set the Prod option in the ServerTokens directive of all configured directories and the Off option in the ServerSignature Off directive (if it doesn't already exist, insert a new one).",
    "payload": {
        "severity": "low",
        "port": [80, 443],
        "service": ["httpd", "apache2", "http"],
        "protocol": ["TCP"],
        "threat": ["Information Leakage (Server version, OS type, modules)", "Reconnaissance"],
        "TTP": ["T1592", "T1595"],
        "files_checked": ["$TARGET_FILE"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "apache_active": "$APACHE_ACTIVE",
            "BF_token_set": "$BF_TOKEN_SET",
            "BF_signature_set": "$BF_SIGNATURE_SET"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "apache_active": "$APACHE_ACTIVE",
            "AF_token_set": "$TOKEN_SET",
            "AF_signature_set": "$SIGNATURE_SET"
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
}

main