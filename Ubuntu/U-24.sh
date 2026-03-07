#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-24.log"
JSON_FILE="$DIR/results/U-24.json"
BACKUP_DIR="$DIR/backup/U-24"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_NFS_ACTIVE="no"
AF_NFS_ACTIVE="no"
DETECT_NOTE=""

VULN_ITEMS=()

TARGET_PROCESSES=("nfsd" "rpc.statd" "rpc.lockd" "statd" "lockd")
TARGET_SYSTEMD=("nfs-server.service" "rpc-statd.service" "nfs-lock.service")

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
}

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log()          { echo -e "$*"; log_file "$*"; }
log_info()     { echo -e "\033[37m[INFO] $*\033[0m";          log_file "[INFO] $*"; }
log_ok()       { echo -e "\033[32m\033[1m[OK] $*\033[0m";     log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_error()    { echo -e "\033[31m\033[1m[ERROR] $*\033[0m";  log_file "[ERROR] $*"; }
log_backup()   { echo -e "\033[37m[BACKUP] $*\033[0m";        log_file "[BACKUP] $*"; }
log_patched()  { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup() {
    local src="$1"
    if [ ! -e "$src" ]; then
        return
    fi

    local ts base name backup_path
    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    backup_path="$BACKUP_DIR/$name"

    cp -p -- "$src" "$backup_path"
    log_backup "$src -> $backup_path"
    BACKUP_MADE="yes"
}

# NFS 서비스/프로세스 활성화 여부 점검
# 인자: _items_var _active_var
check_nfs() {
    local -n _items="$1"
    local -n _active="$2"

    _items=()
    _active="no"

    # 프로세스 점검
    for svc in "${TARGET_PROCESSES[@]}"; do
        local pattern
        pattern="$(printf '%s' "$svc" | sed 's/\./\\./g')"
        if ps -ef | grep -E "\b${pattern}\b" | grep -v grep > /dev/null 2>&1; then
            _active="yes"
            _items+=("process:$svc")
        fi
    done

    # systemd 점검
    if command -v systemctl > /dev/null 2>&1; then
        for unit in "${TARGET_SYSTEMD[@]}"; do
            if systemctl is-active "$unit" 2>/dev/null | grep -Eq "^(active|activating)"; then
                _active="yes"
                _items+=("$unit")
            fi
        done
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-24] NFS Service Deactivation Check"
    log "============================================================="
    log_info "Time: $TS"

    local bf_items=()
    check_nfs bf_items BF_NFS_ACTIVE
    VULN_ITEMS=("${bf_items[@]}")

    if [ "$BF_NFS_ACTIVE" = "yes" ]; then
        DETECT_STATUS="FAIL"
        DETECT_NOTE="If NFS is intentionally used, verify U-25 (NFS Access Control) to restrict exports to specific hosts only."
        for item in "${VULN_ITEMS[@]}"; do
            log_detected "Active NFS service/process: $item"
        done
        log_info "NOTE: $DETECT_NOTE"
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "NFS services are active and must be disabled."
    else
        log_ok "Detect status: PASS"
        log_ok "NFS services are not running."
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

    # systemd 서비스 중지/비활성화
    if command -v systemctl > /dev/null 2>&1; then
        for unit in "${TARGET_SYSTEMD[@]}"; do
            local status_file="$BACKUP_DIR/${unit}.status.bak"
            systemctl status "$unit" > "$status_file" 2>&1 || true
            BACKUP_MADE="yes"
            systemctl stop    "$unit" 2>/dev/null || true
            systemctl disable "$unit" 2>/dev/null || true
            log_patched "Stopped and disabled: $unit"
        done
    fi

    # 남은 프로세스 강제 종료 (rpcbind 제외)
    for svc in "${TARGET_PROCESSES[@]}"; do
        if pgrep -f "$svc" > /dev/null 2>&1; then
            local proc_file="$BACKUP_DIR/process_${svc}.bak"
            ps -ef | grep "$svc" > "$proc_file" 2>&1 || true
            BACKUP_MADE="yes"
            pkill -9 -f "$svc" 2>/dev/null || true
            log_patched "Killed process: $svc"
        fi
    done

    # 조치 후 재검증
    local af_items=()
    check_nfs af_items AF_NFS_ACTIVE

    if [ "$AF_NFS_ACTIVE" = "no" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "All NFS services have been disabled."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        for item in "${af_items[@]}"; do
            log_detected "Still active: $item"
        done
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["CM-7"],
    "check_target": "NFS service deactivation (nfsd, rpc.statd, rpc.lockd via process and systemd)",
    "discussion": "Good: NFS service (nfsd, statd, lockd) is not running.\\nVulnerable: NFS-related daemons are active, which may expose file shares to unauthorized access.",
    "check_content": "ps -ef | grep -E 'nfsd|rpc.statd|rpc.lockd'\\nsystemctl is-active nfs-server.service rpc-statd.service nfs-lock.service",
    "fix_text": "systemctl stop nfs-server rpc-statd nfs-lock\\nsystemctl disable nfs-server rpc-statd nfs-lock",
    "payload": {
        "severity": "high",
        "port": [111, 2049],
        "service": ["nfs", "rpc.statd", "rpc.lockd"],
        "protocol": ["TCP", "UDP"],
        "threat": ["Unauthorized file system access", "Privilege escalation via NFS exports"],
        "TTP": ["T1005", "T1083"],
        "files_checked": ["/etc/exports"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "nfs_active": "$BF_NFS_ACTIVE",
            "note": "$DETECT_NOTE"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "nfs_active": "$AF_NFS_ACTIVE"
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
