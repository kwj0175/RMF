#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-22.log"
JSON_FILE="$DIR/results/U-22.json"
BACKUP_DIR="$DIR/backup/U-22"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

# BF: 조치 전, AF: 조치 후 취약 항목 배열
# 각 요소: "path:owner:perm"
BF_VULN_ITEMS=()
AF_VULN_ITEMS=()

CRONTAB_CMD="/usr/bin/crontab"
CRON_FILES=(
    "/etc/crontab"
    "/etc/cron.hourly"
    "/etc/cron.daily"
    "/etc/cron.weekly"
    "/etc/cron.monthly"
    "/etc/cron.d"
    "/etc/cron.allow"
    "/etc/cron.deny"
    "/var/spool/cron"
)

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

# 취약 여부 점검 함수
# 인자: _result_var (취약 항목을 담을 배열 변수명)
check_cron() {
    local -n _result="$1"
    _result=()

    # 1. /usr/bin/crontab 명령어 점검 (소유자 root, 권한 750 이하, SUID 없어야 함)
    if [ -f "$CRONTAB_CMD" ]; then
        local owner perm suid_flag is_vuln reason
        owner=$(stat -c "%U" "$CRONTAB_CMD")
        perm=$(stat -c "%a" "$CRONTAB_CMD")
        # SUID 비트 확인 (4자리 권한의 앞자리)
        suid_flag=$(stat -c "%A" "$CRONTAB_CMD" | cut -c4)
        is_vuln="false"
        reason=""

        if [ "$owner" != "root" ]; then
            is_vuln="true"
            reason="${reason}[owner:$owner]"
        fi
        # 마지막 3자리만 추출해서 750 초과 여부 확인
        local perm3
        perm3=$(printf '%s' "$perm" | grep -o '...$')
        if [ "$perm3" -gt 750 ] 2>/dev/null; then
            is_vuln="true"
            reason="${reason}[perm:$perm]"
        fi
        if [ "$suid_flag" = "s" ] || [ "$suid_flag" = "S" ]; then
            is_vuln="true"
            reason="${reason}[SUID set]"
        fi

        if [ "$is_vuln" = "true" ]; then
            _result+=("$CRONTAB_CMD:$owner:$perm:$reason")
            log_detected "$CRONTAB_CMD -> $reason"
        fi
    fi

    # 2. cron 관련 파일/디렉터리 점검 (소유자 root, 파일 640 이하, 디렉터리 750 이하)
    for path in "${CRON_FILES[@]}"; do
        [ -e "$path" ] || continue

        local owner perm is_vuln reason
        owner=$(stat -c "%U" "$path")
        perm=$(stat -c "%a" "$path")
        is_vuln="false"
        reason=""

        if [ "$owner" != "root" ]; then
            is_vuln="true"
            reason="${reason}[owner:$owner]"
        fi

        local perm3
        perm3=$(printf '%s' "$perm" | grep -o '...$')
        if [ -d "$path" ]; then
            if [ "$perm3" -gt 750 ] 2>/dev/null; then
                is_vuln="true"
                reason="${reason}[perm:$perm]"
            fi
        else
            if [ "$perm3" -gt 640 ] 2>/dev/null; then
                is_vuln="true"
                reason="${reason}[perm:$perm]"
            fi
        fi

        if [ "$is_vuln" = "true" ]; then
            _result+=("$path:$owner:$perm:$reason")
            log_detected "$path -> $reason"
        fi
    done
}

detect() {
    log "============================================================="
    log "\t\t[U-22] cron File Ownership and Permissions Check"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target: $CRONTAB_CMD, /etc/cron.*, /var/spool/cron"

    check_cron BF_VULN_ITEMS

    if [ "${#BF_VULN_ITEMS[@]}" -gt 0 ]; then
        DETECT_STATUS="FAIL"
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "cron files have insecure ownership or permissions."
    else
        log_ok "Detect status: PASS"
        log_ok "All cron files have proper ownership and permissions."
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

    for item in "${BF_VULN_ITEMS[@]}"; do
        local path
        path="${item%%:*}"

        backup "$path"
        chown root:root "$path" 2>/dev/null

        if [ "$path" = "$CRONTAB_CMD" ]; then
            # SUID 제거 후 750으로 설정
            chmod 750 "$path" 2>/dev/null
            log_patched "Set $path -> root:root 750 (SUID removed)"
        elif [ -d "$path" ]; then
            chmod 750 "$path" 2>/dev/null
            log_patched "Set $path -> root:root 750"
        else
            chmod 640 "$path" 2>/dev/null
            log_patched "Set $path -> root:root 640"
        fi
    done

    # 조치 후 재검증
    check_cron AF_VULN_ITEMS

    if [ "${#AF_VULN_ITEMS[@]}" -eq 0 ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "All cron files have been secured."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        for item in "${AF_VULN_ITEMS[@]}"; do
            log_detected "Still vulnerable: ${item%%:*}"
        done
    fi
    log "=============================================================\n"
}

build_json_array() {
    local -n _arr="$1"
    local out="[" first=1
    for item in "${_arr[@]}"; do
        local path owner perm reason
        path=$(echo "$item" | cut -d: -f1)
        owner=$(echo "$item" | cut -d: -f2)
        perm=$(echo "$item" | cut -d: -f3)
        reason=$(echo "$item" | cut -d: -f4-)
        [ "$first" -eq 1 ] && first=0 || out="${out},"
        out="${out}{\"path\":\"${path}\",\"owner\":\"${owner}\",\"perm\":\"${perm}\",\"reason\":\"${reason}\"}"
    done
    printf '%s' "${out}]"
}

write_json() {
    local bf_list af_list
    bf_list="$(build_json_array BF_VULN_ITEMS)"
    af_list="$(build_json_array AF_VULN_ITEMS)"

    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6", "CM-6"],
    "check_target": "cron command and related file ownership and permissions",
    "discussion": "Good: /usr/bin/crontab has no SUID and is 750 or less; cron files are owned by root with permissions 640 or less (750 for directories).\\nVulnerable: cron files have non-root owner, excessive permissions, or crontab command has SUID set.",
    "check_content": "stat -c '%U %a' /usr/bin/crontab /etc/crontab /etc/cron.* /var/spool/cron",
    "fix_text": "Step 1) chmod 750 /usr/bin/crontab  (remove SUID, restrict to root/cron group)\\nStep 2) chown root <cron_file> && chmod 640 <cron_file>  (files)\\n        chown root <cron_dir>  && chmod 750 <cron_dir>   (directories)",
    "payload": {
        "severity": "high",
        "port": [],
        "service": ["cron"],
        "protocol": [],
        "threat": ["Unauthorized Job Scheduling", "Privilege Escalation"],
        "TTP": ["T1053.003", "T1548.001"],
        "files_checked": ["/usr/bin/crontab", "/etc/crontab", "/etc/cron.*", "/var/spool/cron"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "vuln_files": $bf_list
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "vuln_files": $af_list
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
