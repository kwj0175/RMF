#!/usr/bin/env bash
set -u

# 1. Initial Settings
TS="$(date +%Y-%m-%dT%H:%M:%S%z)"
SYS_HOSTNAME="$(hostname)"
SYS_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'Unknown')"

DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
BACKUP_DIR="$DIR/backup/U-30"

mkdir -p "$DIR/logs" "$DIR/results" "$BACKUP_DIR"
LOG_FILE="$DIR/logs/U-30.log"
JSON_FILE="$DIR/results/U-30.json"

RESET="\033[0m"; WHITE="\033[37m"; RED="\033[31m"; GREEN="\033[32m"; YELLOW="\033[33m"; CYAN="\033[36m"
BOLD="\033[1m"

log_raw() { echo -e "$*" | tee -a "$LOG_FILE"; }
log_info() { log_raw "${WHITE}[INFO] $*${RESET}"; }
log_detected_fail() { log_raw "${YELLOW}${BOLD}[DETECTED] $*${RESET}"; }
log_ok_label() { log_raw "${GREEN}${BOLD}[OK] $*${RESET}"; }
log_patched() { log_raw "${GREEN}${BOLD}[PATCHED] $*${RESET}"; }
log_backup() { log_raw "${WHITE}[BACKUP] $*${RESET}"; }
log_ask() { echo -ne "${CYAN}${BOLD}$*${RESET}"; }

ask_remediate() {
    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then return 0
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then return 1
    fi
    log_raw "=============================================================================="
    log_ask "Proceed with remediation (Stop & Disable Sendmail)? (Y/n): "
    read -r ans || true
    echo "$ans" >> "$LOG_FILE"
    log_raw "=============================================================================="
    [[ "${ans:-N}" =~ ^[yY]$ ]]
}

bk() { [[ -e "$1" ]] && cp -a "$1" "$BACKUP_DIR" && log_backup "$1 -> ${BACKUP_DIR}/$(basename "$1").${TS}.bak"; }
have_cmd(){ command -v "$1" >/dev/null 2>&1; }

DETECT_STATUS="PASS"
REMEDIATE_STATUS="PASS"
SENDMAIL_ACTIVE="no"
SENDMAIL_VERSION="Unknown"
SAFE_VERSION="8.15.2"

detect() {
    DETECT_STATUS="PASS"
    SENDMAIL_ACTIVE="no"
    
    # 1. 실행 여부 판단
    if ps -ef | grep "sendmail" | grep -v grep >/dev/null 2>&1 || \
       (have_cmd systemctl && systemctl is-active sendmail.service 2>/dev/null | grep -Eq "^(active|activating)"); then
        
        SENDMAIL_ACTIVE="yes"
        
        # 2. 버전 추출
        if have_cmd sendmail; then
            ver_info=$(sendmail -d0.1 < /dev/null 2>&1 | grep "Version")
            if [[ -n "$ver_info" ]]; then
                SENDMAIL_VERSION=$(echo "$ver_info" | awk '{print $2}')
            else
                if have_cmd dpkg; then
                    SENDMAIL_VERSION=$(dpkg -s sendmail 2>/dev/null | grep Version | awk '{print $2}' | cut -d'-' -f1)
                elif have_cmd rpm; then
                    SENDMAIL_VERSION=$(rpm -q --queryformat '%{VERSION}' sendmail 2>/dev/null)
                fi
            fi
        fi

        # 3. 버전 비교 로직 (핵심 수정 사항)
        if [[ "$SENDMAIL_VERSION" != "Unknown" && -n "$SENDMAIL_VERSION" ]]; then
            # sort -V 를 이용하여 가장 낮은 버전을 추출
            LOWER_VER=$(printf '%s\n' "$SAFE_VERSION" "$SENDMAIL_VERSION" | sort -V | head -n1)
            
            if [[ "$LOWER_VER" == "$SAFE_VERSION" ]]; then
                # 예: 기준(8.15.2) <= 현재(8.17.1) 이므로 양호 처리
                DETECT_STATUS="PASS"
                log_ok_label "Sendmail is active, but running a SAFE version ($SENDMAIL_VERSION >= $SAFE_VERSION)"
            else
                # 예: 현재(8.14.4) < 기준(8.15.2) 이므로 취약 처리
                DETECT_STATUS="FAIL"
                log_detected_fail "Vulnerable Sendmail version running: $SENDMAIL_VERSION (< $SAFE_VERSION)"
            fi
        else
            # 버전 확인 실패 시 보안상 취약(FAIL) 간주
            DETECT_STATUS="FAIL"
            log_detected_fail "Sendmail is active, but version could not be determined."
        fi
    fi
}

log_raw "=============================================================================="
log_raw "               [U-30] Sendmail Version Check"
log_raw "=============================================================================="
log_info "Target: $SYS_HOSTNAME ($SYS_IP) | Time: $TS"

detect
INIT_STATUS="$DETECT_STATUS"

log_raw "============================== Detect Result ==============================="
if [[ "$INIT_STATUS" == "FAIL" ]]; then
    echo ""
    log_info "Recommendation: Stop service if unused, or upgrade to version > $SAFE_VERSION."
    
    if ask_remediate; then
        echo ""
        [[ -f "/etc/mail/sendmail.cf" ]] && bk "/etc/mail/sendmail.cf"
        
        if pgrep -f sendmail >/dev/null 2>&1; then
            ps -ef | grep sendmail > "$BACKUP_DIR/process_list.bak"
            pkill -9 -f sendmail 2>/dev/null || true
            log_patched "Killed Sendmail processes"
        fi

        if have_cmd systemctl; then
            systemctl status sendmail > "$BACKUP_DIR/systemd_status.bak" 2>&1 || true
            systemctl stop sendmail 2>/dev/null || true
            systemctl disable sendmail 2>/dev/null || true
            log_patched "Stopped and Disabled sendmail.service"
        fi
        
        echo ""; log_raw "============================= Remediate Result ============================="; sleep 2; detect
        # 재점검 로직 단순화
        if [[ "$SENDMAIL_ACTIVE" == "no" ]]; then REMEDIATE_STATUS="PASS"; log_ok_label "Remediate Status: PASS"; else REMEDIATE_STATUS="FAIL"; log_detected_fail "Remediate Status: FAIL"; fi
    else
        log_info "Remediation Skipped."; REMEDIATE_STATUS="SKIPPED"
    fi
elif [[ "$INIT_STATUS" == "PASS" && "$SENDMAIL_ACTIVE" == "no" ]]; then
    log_ok_label "Detect Status: PASS (Sendmail is not running)"
fi

cat <<EOF > "$JSON_FILE"
{
  "date": "$TS",
  "control_family": ["SI-2"],
  "check_target": "Sendmail Version Check",
  "discussion": "Good: Sendmail is inactive or running version >= $SAFE_VERSION.\nVulnerable: Running older vulnerable version.",
  "check_content": "Compare running Sendmail version against $SAFE_VERSION.",
  "fix_text": "Stop service if unneeded or patch to the latest version.",
  "payload": {
    "severity": "high",
    "version_found": "$SENDMAIL_VERSION"
  },
  "results": [
    { "phase": "detect", "status": "$INIT_STATUS" },
    { "phase": "remediate", "status": "$REMEDIATE_STATUS" }
  ]
}
EOF

echo ""; log_raw "=============================================================================="
log_info "Process completed. Log: $LOG_FILE | JSON: $JSON_FILE"
[[ -d "$BACKUP_DIR" ]] && log_info "Backups saved to: $BACKUP_DIR"
log_raw "=============================================================================="
