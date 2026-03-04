#!/usr/bin/env bash
set -u

# 1. Initial Settings
TS="$(date +%Y-%m-%dT%H:%M:%S%z)"
SYS_HOSTNAME="$(hostname)"
SYS_IP="$(hostname -I 2>/dev/null | awk '{print $1}' || echo 'Unknown')"

DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
BACKUP_DIR="$DIR/backup/U-24"

mkdir -p "$DIR/logs" "$DIR/results" "$BACKUP_DIR"
LOG_FILE="$DIR/logs/U-24.log"
JSON_FILE="$DIR/results/U-24.json"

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
    log_ask "Proceed with remediation (Stop & Disable NFS services)? (Y/n): "
    read -r ans || true
    echo "$ans" >> "$LOG_FILE"
    log_raw "=============================================================================="
    [[ "${ans:-N}" =~ ^[yY]$ ]]
}

bk() { [[ -e "$1" ]] && cp -a "$1" "$BACKUP_DIR" && log_backup "$1 -> ${BACKUP_DIR}/$(basename "$1").${TS}.bak"; }
have_cmd(){ command -v "$1" >/dev/null 2>&1; }

DETECT_STATUS="PASS"
REMEDIATE_STATUS="PASS"
NFS_ACTIVE="no"
VULN_ITEMS=()

# KISA 가이드 기준 핵심 NFS 데몬 (rpcbind, mountd 제외)
TARGET_PROCESSES=("nfsd" "rpc.statd" "rpc.lockd" "statd" "lockd")
TARGET_SYSTEMD=("nfs-server.service" "rpc-statd.service" "nfs-lock.service")

detect() {
    DETECT_STATUS="PASS"
    NFS_ACTIVE="no"
    VULN_ITEMS=()

    # 1. 프로세스 점검
    for svc in "${TARGET_PROCESSES[@]}"; do
        if ps -ef | grep -E "\b$svc\b" | grep -v grep >/dev/null 2>&1; then
            NFS_ACTIVE="yes"
            VULN_ITEMS+=("$svc")
        fi
    done

    # 2. Systemd 점검
    if have_cmd systemctl; then
        for unit in "${TARGET_SYSTEMD[@]}"; do
            if systemctl is-active "$unit" 2>/dev/null | grep -Eq "^(active|activating)"; then
                NFS_ACTIVE="yes"
                VULN_ITEMS+=("$unit")
            fi
        done
    fi

    # 3. 종합 판별 로직 (NFS 프로세스가 켜져있을 때만 취약으로 간주)
    if [[ "$NFS_ACTIVE" == "yes" ]]; then
        DETECT_STATUS="FAIL"
        if [[ -f /etc/exports ]] && grep -vE "^#|^$" /etc/exports >/dev/null 2>&1; then
            log_detected_fail "NFS processes are running AND /etc/exports has active shares."
        else
            log_detected_fail "NFS processes are running (even without active exports)."
        fi
    fi
}

log_raw "=============================================================================="
log_raw "               [U-24] NFS Service Deactivation Check"
log_raw "=============================================================================="
log_info "Target: $SYS_HOSTNAME ($SYS_IP) | Time: $TS"

detect
INIT_STATUS="$DETECT_STATUS"

log_raw "============================== Detect Result ==============================="
if [[ "$INIT_STATUS" == "FAIL" ]]; then
    log_detected_fail "Detect Status: FAIL"
    for item in "${VULN_ITEMS[@]}"; do log_detected_fail " - Active Service/Process: $item"; done
    echo ""
    
    if ask_remediate; then
        echo ""
        # 안전한 시스템 조치 (NFS 전용 서비스만 제어)
        if have_cmd systemctl; then
            for unit in "${TARGET_SYSTEMD[@]}"; do
                systemctl status "$unit" > "$BACKUP_DIR/$unit.status.bak" 2>&1 || true
                systemctl stop "$unit" 2>/dev/null || true
                systemctl disable "$unit" 2>/dev/null || true
            done
            log_patched "Stopped and disabled Systemd NFS services."
        fi

        # 최후 수단 프로세스 Kill (rpcbind 절대 건드리지 않음)
        for svc in "${TARGET_PROCESSES[@]}"; do
            if pgrep -f "$svc" >/dev/null 2>&1; then
                ps -ef | grep "$svc" >> "$BACKUP_DIR/process_list.bak"
                pkill -9 -f "$svc" 2>/dev/null || true
                log_patched "Killed process: $svc"
            fi
        done
        
        echo ""; log_raw "============================= Remediate Result ============================="; sleep 2; detect
        if [[ "$DETECT_STATUS" == "PASS" ]]; then REMEDIATE_STATUS="PASS"; log_ok_label "Remediate Status: PASS"; else REMEDIATE_STATUS="FAIL"; log_detected_fail "Remediate Status: FAIL"; fi
    else
        log_info "Remediation Skipped."; REMEDIATE_STATUS="SKIPPED"
    fi
else
    log_ok_label "Detect Status: PASS"
    log_info "NFS is not running. (/etc/exports check bypassed)"
    REMEDIATE_STATUS="PASS"
fi

cat <<EOF > "$JSON_FILE"
{
  "date": "$TS",
  "control_family": ["CM-7"],
  "check_target": "NFS Service Deactivation",
  "discussion": "Good: NFS service is not running.\nVulnerable: NFS (nfsd, statd, lockd) is active.",
  "check_content": "Check running NFS processes. Only triggers if processes are active.",
  "fix_text": "Stop and disable nfs-server, rpc-statd, nfs-lock services.",
  "payload": {
    "severity": "high",
    "service": ["nfs", "statd", "lockd"]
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
