#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-17.log"
JSON_FILE="$DIR/results/U-17.json"
BACKUP_DIR="$DIR/backup/U-17"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
RSERVICE_ACTIVE="no"

EQUIV_FILE="/etc/hosts.equiv"

VULN_FILES=()
BF_VULN_FILES=()
AF_STATUS="N/A"
BACKUP_MADE="no"

check_rservice_active() {
    local found="no"

    # 1. systemd 서비스 점검
    local systemd_services=(
        "rsh.socket" "rsh.service"
        "rlogin.socket" "rlogin.service"
        "rexec.socket" "rexec.service"
        "rsh-server.service" "rlogin-server.service"
    )
    for svc in "${systemd_services[@]}"; do
        if systemctl is-active --quiet "$svc" 2>/dev/null; then
            found="yes"
            log_info "Active systemd service found: $svc"
        fi
    done

    # 2. inetd 점검 (/etc/inetd.conf)
    if [ -f /etc/inetd.conf ]; then
        local inetd_hit
        inetd_hit=$(grep -E '^[[:space:]]*(shell|login|exec)[[:space:]]' /etc/inetd.conf 2>/dev/null | grep -v '^[[:space:]]*#' || true)
        if [ -n "$inetd_hit" ]; then
            found="yes"
            log_info "Active inetd entry found:"
            while IFS= read -r line; do
                log_info "  $line"
            done <<< "$inetd_hit"
        fi
    fi

    # 3. xinetd 점검 (/etc/xinetd.d/)
    if [ -d /etc/xinetd.d ]; then
        for f in /etc/xinetd.d/*; do
            [ -f "$f" ] || continue
            local bname
            bname="$(basename "$f")"
            case "$bname" in rsh|rlogin|rexec|shell|login|exec) ;;
                *) continue ;;
            esac
            if grep -Eq '^[[:space:]]*disable[[:space:]]*=[[:space:]]*no' "$f" 2>/dev/null; then
                found="yes"
                log_info "Active xinetd service found: $f"
            fi
        done
    fi

    RSERVICE_ACTIVE="$found"
}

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
    local ts base name
    
    if [ ! -f "$src" ]; then
        return
    fi

    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    local backup_path="$BACKUP_DIR/$name"

    cp -p -- "$src" "$backup_path"
    log_backup "$src -> $backup_path"
    BACKUP_MADE="yes"
}

# 단일 파일 점검 함수
check_file() {
    local file="$1"
    local expected_owner="$2"
    local is_vuln="false"
    local reason=""

    if [ ! -f "$file" ]; then
        return
    fi

    # 1. 소유자 점검 (root 이거나 해당 홈디렉토리의 사용자여야 함)
    local owner=$(stat -c %U "$file")
    if [ "$owner" != "$expected_owner" ] && [ "$owner" != "root" ]; then
        is_vuln="true"
        reason="$reason [Bad Owner: $owner]"
    fi

    # 2. 권한 점검 (600 이하인지 확인. 그룹/기타 사용자 권한이 없어야 하고 소유자는 6 이하)
    local perm=$(stat -c %a "$file")
    # 3자리(또는 4자리) 권한의 마지막 3자리를 추출
    perm=$(printf "%03d" "$perm" | grep -o '...$')
    if [[ ! "$perm" =~ ^[0-6]00$ ]]; then
        is_vuln="true"
        reason="$reason [Bad Perm: $perm]"
    fi

    # 3. '+' 기호 존재 여부 점검 (주석이 아닌 줄에 + 가 포함되어 있는지)
    if grep -E '^[^#]*\+' "$file" >/dev/null 2>&1; then
        is_vuln="true"
        reason="$reason [Contains '+']"
    fi

    if [ "$is_vuln" = "true" ]; then
        DETECT_STATUS="FAIL"
        log_detected "$file ->$reason"
        VULN_FILES+=("$file:$expected_owner")
        BF_VULN_FILES+=("${file}${reason}")
    fi
}

detect() {
    log "============================================================="
    log "\t\t[U-17] Restrict use of .rhosts and hosts.equiv"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Target files: /etc/hosts.equiv, \$HOME/.rhosts for all users"

    # 0. r-service(rsh/rlogin/rexec) 활성화 여부 점검
    log_info "Checking r-service (rsh/rlogin/rexec) activation..."
    check_rservice_active

    if [ "$RSERVICE_ACTIVE" = "no" ]; then
        DETECT_STATUS="PASS"
        log "\n======================= Detect Result ======================="
        log_ok "Detect status: PASS"
        log_ok "r-services (rsh/rlogin/rexec) are not active. No further check required."
        log "=============================================================\n"
        return
    fi

    log_info "r-services are active. Proceeding to check trust files..."

    # 1. 시스템 전역 설정 파일 점검
    check_file "$EQUIV_FILE" "root"

    # 2. 시스템 내 모든 사용자의 홈 디렉토리를 순회하며 .rhosts 점검
    while IFS=: read -r user _ _ _ _ homedir _; do
        if [ -n "$homedir" ] && [ -d "$homedir" ]; then
            check_file "$homedir/.rhosts" "$user"
        fi
    done < /etc/passwd

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "Vulnerable files found. Review the rules."
    else
        log_ok "Detect status: PASS"
        log_ok "r-services active but no vulnerable trust files found."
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

    # 취약 파일로 등록된 항목들 순회하며 조치
    for item in "${VULN_FILES[@]}"; do
        file="${item%:*}"
        expected_owner="${item#*:}"

        backup "$file"

        # 1. '+' 기호가 있는 줄 주석 처리
        if grep -E '^[^#]*\+' "$file" >/dev/null 2>&1; then
            sed -i -E 's/^([^#]*\+.*)/# \1/g' "$file"
            log_patched "Commented out lines containing '+' in $file"
        fi

        # 2. 소유자 변경 (필요시)
        local owner
        owner=$(stat -c %U "$file")
        if [ "$owner" != "$expected_owner" ] && [ "$owner" != "root" ]; then
            chown "$expected_owner" "$file"
            log_patched "Changed owner of $file to $expected_owner"
        fi

        # 3. 권한 변경 (600 이하가 아니면 강제로 600으로 맞춤)
        local perm
        perm=$(stat -c %a "$file")
        perm=$(printf "%03d" "$perm" | grep -o '...$')
        if [[ ! "$perm" =~ ^[0-6]00$ ]]; then
            chmod 600 "$file"
            log_patched "Changed permissions of $file to 600"
        fi
    done

    # 조치 후 재검증
    DETECT_STATUS="PASS"
    VULN_FILES=()
    check_file "$EQUIV_FILE" "root"
    while IFS=: read -r user _ _ _ _ homedir _; do
        if [ -n "$homedir" ] && [ -d "$homedir" ]; then
            check_file "$homedir/.rhosts" "$user"
        fi
    done < /etc/passwd

    if [ "$DETECT_STATUS" = "PASS" ]; then
        REMEDIATE_STATUS="PASS"
        AF_STATUS="PASS"
        log_ok "Remediate status: PASS"
        log_ok "All vulnerable r-command configuration files have been secured."
    else
        REMEDIATE_STATUS="FAIL"
        AF_STATUS="FAIL"
        log_detected "Remediate status: FAIL"
        log_detected "Some files could not be fully remediated."
    fi
    log "=============================================================\n"
}

write_json() {
    # BF_VULN_FILES 배열을 JSON 배열로 변환
    local bf_list="[" first=1
    for item in "${BF_VULN_FILES[@]}"; do
        local escaped="${item//\"/\\\"}"
        [ "$first" -eq 1 ] && first=0 || bf_list="${bf_list},"
        bf_list="${bf_list}\"${escaped}\""
    done
    bf_list="${bf_list}]"

    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6"],
    "check_target": "rhosts and hosts.equiv file owner, permission, and content",
    "discussion": "Good: r-services not in use, or .rhosts/hosts.equiv files are owned by root/account, permission is 600 or less, and no '+' entry exists.\\nVulnerable: Bad owner, permission exceeds 600, or '+' sign exists allowing unrestricted remote access.",
    "check_content": "Check /etc/hosts.equiv and each user's ~/.rhosts for owner, permission (<=600), and '+' entries",
    "fix_text": "Step 1) Change owner to root or account owner\\nStep 2) chmod 600 <file>\\nStep 3) Remove or comment out lines containing '+'",
    "payload": {
        "severity": "high",
        "port": [512, 513, 514],
        "service": ["rsh", "rlogin", "rexec"],
        "protocol": ["TCP"],
        "threat": ["Unauthorized Access", "Remote Code Execution"],
        "TTP": ["T1021.004", "T1078"],
        "files_checked": ["/etc/hosts.equiv", "\$HOME/.rhosts"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "rservice_active": "$RSERVICE_ACTIVE",
            "vuln_files": $bf_list
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS"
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
