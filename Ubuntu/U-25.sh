#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-25.log"
JSON_FILE="$DIR/results/U-25.json"
BACKUP_DIR="$DIR/backup/U-25"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_NFS_ACTIVE="no"
BF_WILDCARD="no"
AF_NFS_ACTIVE="no"
AF_WILDCARD="no"

EXPORTS_FILE="/etc/exports"

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
}

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log()          { echo -e "$*"; log_file "$*"; }
log_info()     { echo -e "\033[37m[INFO] $*\033[0m";           log_file "[INFO] $*"; }
log_ok()       { echo -e "\033[32m\033[1m[OK] $*\033[0m";      log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_error()    { echo -e "\033[31m\033[1m[ERROR] $*\033[0m";   log_file "[ERROR] $*"; }
log_backup()   { echo -e "\033[37m[BACKUP] $*\033[0m";         log_file "[BACKUP] $*"; }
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

# NFS 접근 통제 상태 점검
# 인자: _nfs_active_var _wildcard_var
check_nfs_exports() {
    local -n _nfs_active="$1"
    local -n _wildcard="$2"

    _nfs_active="no"
    _wildcard="no"

    # NFS 프로세스 활성화 여부 (참고용)
    if pgrep -f "nfsd|mountd|statd|rpcbind" > /dev/null 2>&1; then
        _nfs_active="yes"
    fi

    # /etc/exports 와일드카드(*) 점검
    if [ -f "$EXPORTS_FILE" ]; then
        if grep -vE "^[[:space:]]*#|^[[:space:]]*$" "$EXPORTS_FILE" \
            | grep -qE "(^|[[:space:]])\*(\(|[[:space:]]|$)"; then
            _wildcard="yes"
        fi
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-25] NFS Access Control Check"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target file: $EXPORTS_FILE"

    check_nfs_exports BF_NFS_ACTIVE BF_WILDCARD

    if [ "$BF_WILDCARD" = "yes" ]; then
        DETECT_STATUS="FAIL"
        log_detected "Wildcard (*) entry found in $EXPORTS_FILE"
        log_info "NFS service active: $BF_NFS_ACTIVE"
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "NFS exports allow access from all hosts (*). Restrict to specific hosts."
    else
        log_ok "Detect status: PASS"
        log_ok "No wildcard entries in $EXPORTS_FILE (or file does not exist)."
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
        AF_NFS_ACTIVE="$BF_NFS_ACTIVE"
        AF_WILDCARD="$BF_WILDCARD"
        return
    fi

    log "\n===================== Remediate Result ======================"

    backup "$EXPORTS_FILE"

    # 와일드카드(*) 엔트리 주석 처리
    local tmp_file
    tmp_file=$(mktemp)
    awk '{
        if ($0 !~ /^[[:space:]]*#/ && $0 !~ /^[[:space:]]*$/) {
            if ($0 ~ /(^|[[:space:]])\*(\(|[[:space:]]|$)/) {
                print "# " $0 "  # Commented by U-25 Script"
            } else {
                print $0
            }
        } else {
            print $0
        }
    }' "$EXPORTS_FILE" > "$tmp_file"
    mv "$tmp_file" "$EXPORTS_FILE"
    chmod 644 "$EXPORTS_FILE"
    log_patched "Commented out wildcard entries in $EXPORTS_FILE"

    # 변경사항 적용
    if command -v exportfs > /dev/null 2>&1; then
        exportfs -ra > /dev/null 2>&1 || true
        log_info "Applied changes via exportfs -ra"
    elif command -v systemctl > /dev/null 2>&1; then
        systemctl reload nfs-server 2>/dev/null \
            || systemctl restart nfs-server 2>/dev/null \
            || true
        log_info "Reloaded NFS service"
    fi

    # 조치 후 재검증
    check_nfs_exports AF_NFS_ACTIVE AF_WILDCARD

    if [ "$AF_WILDCARD" = "no" ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "Wildcard entries have been removed from $EXPORTS_FILE."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "Wildcard entries still exist in $EXPORTS_FILE."
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-3"],
    "check_target": "NFS access control - wildcard (*) restriction in /etc/exports",
    "discussion": "Good: /etc/exports does not contain wildcard (*) entries, access is restricted to specific hosts.\\nVulnerable: /etc/exports allows access from all hosts (*), enabling unauthorized file system access.",
    "check_content": "grep -v '^#' /etc/exports | grep -E '(^|[[:space:]])\\*'",
    "fix_text": "Comment out or remove wildcard entries in /etc/exports, then run: exportfs -ra",
    "payload": {
        "severity": "high",
        "port": [111, 2049],
        "service": ["nfs", "rpcbind", "mountd"],
        "protocol": ["TCP", "UDP"],
        "threat": ["Unauthorized file system access", "Sensitive data exposure via NFS"],
        "TTP": ["T1135", "T1005"],
        "files_checked": ["/etc/exports"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "nfs_active": "$BF_NFS_ACTIVE",
            "wildcard_in_exports": "$BF_WILDCARD"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "nfs_active": "$AF_NFS_ACTIVE",
            "wildcard_in_exports": "$AF_WILDCARD"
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
