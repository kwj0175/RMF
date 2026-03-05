#!/bin/bash

# 1. 환경 설정 및 변수 초기화
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-10.log"
JSON_FILE="$DIR/results/U-10.json"
BACKUP_DIR="$DIR/backup/U-10"

DETECT_STATUS="FAIL"       # A9: 표준 초기값
REMEDIATE_STATUS="FAIL"
INETD_EXISTS="no"

# BF (Before Fix) - E3
BF_DETECT_STATUS="FAIL"
BF_INETD_RES="Not Found"
BF_XINETD_RES="Not Found"
BF_XINETD_DIR_RES="Not Found"

# AF (After Fix) - F7
AF_INETD_RES="Not Found"
AF_XINETD_RES="Not Found"
AF_XINETD_DIR_RES="Not Found"

BACKUP_FILE=""

# 2. 경로 초기화 및 로그 함수
init_path() { mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"; }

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

# 3. 백업 함수
backup() {
    local src="$1"
    local ts=$(date '+%Y%m%d_%H%M%S')
    local base="$(basename "$src")"
    local name="${base}.${ts}.bak"
    if [ -f "$src" ]; then
        BACKUP_FILE="$BACKUP_DIR/$name"
        cp -p -- "$src" "$BACKUP_FILE"
        log_backup "$src -> $name"
    fi
}

# A8: 전역 범위로 이동 + if 구문으로 연산자 우선순위 버그 수정
check_vuln() {
    local f="$1"
    [ ! -f "$f" ] && return 0
    local owner perm
    owner=$(stat -c "%U" "$f")
    perm=$(stat -c "%a" "$f")
    if [ "$owner" != "root" ] || [ "$perm" != "600" ]; then return 1; fi
    return 0
}

# 4. 점검 함수
detect() {
    log "============================================================="
    log "\t\t[U-10] Owner and permission of (x)inetd.conf"
    log "============================================================="
    log_info "$TS"
    log_info "assessment file: /etc/inetd.conf, /etc/xinetd.conf, /etc/xinetd.d/*"

    INETD_EXISTS="no"
    INETD_RES="Not Found"
    XINETD_RES="Not Found"
    XINETD_DIR_RES="Not Found"
    DETECT_STATUS="PASS"   # A9: 파일 없는 경우 기본 PASS (inetd 미사용 = 취약 아님)

    if [ -f "/etc/inetd.conf" ]; then
        INETD_EXISTS="yes"
        if check_vuln "/etc/inetd.conf"; then INETD_RES="yes"; else INETD_RES="no (Vulnerable)"; DETECT_STATUS="FAIL"; fi
    fi

    [ -f "/etc/xinetd.conf" ] && { if check_vuln "/etc/xinetd.conf"; then XINETD_RES="yes"; else XINETD_RES="no (Vulnerable)"; DETECT_STATUS="FAIL"; fi; }
    if [ -d "/etc/xinetd.d" ] && [ "$(ls -A /etc/xinetd.d)" ]; then
        XINETD_DIR_RES="yes"
        for f in /etc/xinetd.d/*; do [ -e "$f" ] || continue
            if ! check_vuln "$f"; then XINETD_DIR_RES="no (Vulnerable)"; DETECT_STATUS="FAIL"; break; fi
        done
    fi

    # E3: BF 저장
    BF_DETECT_STATUS="$DETECT_STATUS"
    BF_INETD_RES="$INETD_RES"
    BF_XINETD_RES="$XINETD_RES"
    BF_XINETD_DIR_RES="$XINETD_DIR_RES"

    log "====================== Detect Result ========================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect Status: FAIL"
        log_detected "inetd_conf_root_600: $INETD_RES"
        log_detected "xinetd_conf_root_600: $XINETD_RES"
        log_detected "xinetd_dir_root_600: $XINETD_DIR_RES"
    else
        log_ok "Detect Status: PASS"
        log_ok "inetd_conf_root_600: $INETD_RES"
        log_ok "xinetd_conf_root_600: $XINETD_RES"
        log_ok "xinetd_dir_root_600: $XINETD_DIR_RES"
    fi
    log "=============================================================\n"
}

# 5. 조치 함수
remediate() {
    if [ "$DETECT_STATUS" != "FAIL" ]; then   # E2: [[ ]] → [ ]
        log_info "Not vulnerable. Remediation skipped."
        REMEDIATE_STATUS="PASS"
        AF_INETD_RES="$BF_INETD_RES"
        AF_XINETD_RES="$BF_XINETD_RES"
        AF_XINETD_DIR_RES="$BF_XINETD_DIR_RES"
        return
    fi

    if   [ "$_AUTO_ARG" = "-y" ] || [ "$_AUTO_ARG" = "--yes" ]; then
        log_file "[INFO] Proceed with remediation? (Y/n): yes"
    elif [ "$_AUTO_ARG" = "-n" ] || [ "$_AUTO_ARG" = "--no"  ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"
        AF_INETD_RES="$BF_INETD_RES"
        AF_XINETD_RES="$BF_XINETD_RES"
        AF_XINETD_DIR_RES="$BF_XINETD_DIR_RES"
        return
    else
        read -rp "Proceed with remediation? (Y/n): " answer
        log_file "[INFO] Proceed with remediation? (Y/n): $answer"
        case "$answer" in
            [Yy]|"") ;;
            *)  log_info "Remediation skipped by user request."
                REMEDIATE_STATUS="SKIPPED"
                AF_INETD_RES="$BF_INETD_RES"
                AF_XINETD_RES="$BF_XINETD_RES"
                AF_XINETD_DIR_RES="$BF_XINETD_DIR_RES"
                return ;;
        esac
    fi

    log_info "Starting remediation..."
    fix_it() {
        local f="$1"; [ ! -f "$f" ] && return
        if [ "$(stat -c "%U" "$f")" != "root" ] || [ "$(stat -c "%a" "$f")" != "600" ]; then
            backup "$f"
            chown root "$f" && chmod 600 "$f" && log_patched "Changed $f to root:600"
        fi
    }

    fix_it "/etc/inetd.conf"
    fix_it "/etc/xinetd.conf"
    for f in /etc/xinetd.d/*; do [ -e "$f" ] && fix_it "$f"; done

    # F7: 조치 후 실제 재점검으로 AF 상태 확인
    AF_INETD_RES="Not Found"
    AF_XINETD_RES="Not Found"
    AF_XINETD_DIR_RES="Not Found"

    if [ -f "/etc/inetd.conf" ]; then
        if check_vuln "/etc/inetd.conf"; then AF_INETD_RES="yes"; else AF_INETD_RES="no (Vulnerable)"; fi
    fi
    if [ -f "/etc/xinetd.conf" ]; then
        if check_vuln "/etc/xinetd.conf"; then AF_XINETD_RES="yes"; else AF_XINETD_RES="no (Vulnerable)"; fi
    fi
    if [ -d "/etc/xinetd.d" ] && [ "$(ls -A /etc/xinetd.d)" ]; then
        AF_XINETD_DIR_RES="yes"
        for f in /etc/xinetd.d/*; do [ -e "$f" ] || continue
            if ! check_vuln "$f"; then AF_XINETD_DIR_RES="no (Vulnerable)"; break; fi
        done
    fi

    if echo "$AF_INETD_RES $AF_XINETD_RES $AF_XINETD_DIR_RES" | grep -q "Vulnerable"; then
        REMEDIATE_STATUS="FAIL"
    else
        REMEDIATE_STATUS="PASS"
    fi

    log "\n====================== Remediate Result ======================"
    if [ "$REMEDIATE_STATUS" = "PASS" ]; then
        log_ok "Remediate Status: $REMEDIATE_STATUS"
        log_ok "inetd_conf_root_600: $AF_INETD_RES"
        log_ok "xinetd_conf_root_600: $AF_XINETD_RES"
        log_ok "xinetd_dir_root_600: $AF_XINETD_DIR_RES"
    else
        log_detected "Remediate Status: $REMEDIATE_STATUS"
        log_detected "inetd_conf_root_600: $AF_INETD_RES"
        log_detected "xinetd_conf_root_600: $AF_XINETD_RES"
        log_detected "xinetd_dir_root_600: $AF_XINETD_DIR_RES"
    fi
    log "=============================================================\n"
}

# 6. JSON 작성
write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-2"],
    "check_target": "Set the owner and permissions of the /etc/(x)inetd.conf file",
    "discussion": "Good : If the owner of the /etc/inetd.conf file is root and permission is 600. \nVulnerability: If the owner of the /etc/inetd.conf file is not root or permission is not 600",
    "check_content": "#ls -l /etc/inetd.conf\nrw------- root <inetd.conf file>\n[Xinetd]\n#ls -l /etc/xinetd.conf\n#ls -al /etc/xinetd.d/*\nrw------- root <xinetd.conf file>\nrw------- root <xinetd All files in the directory>",
    "fix_text": "#chown root /etc/inetd.conf\n#chmod 600 /etc/inetd.conf\n[Xinetd]\n#chown root /etc/xinetd.conf\n#chmod 600 /etc/xinetd.conf",
    "payload": {
        "severity": "high",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": [],
        "TTP": [],
        "files_checked": ["/etc/inetd.conf", "/etc/xinetd.conf", "/etc/xinetd.d/*"]
    },
    "results": [
    {
      "phase": "detect",
      "status": "$BF_DETECT_STATUS",
      "inetd_conf_exists": "$INETD_EXISTS",
      "inetd_conf_root_600": "$BF_INETD_RES",
      "xinetd_conf_root_600": "$BF_XINETD_RES",
      "xinetd_dir_root_600": "$BF_XINETD_DIR_RES"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "inetd_conf_exists": "$INETD_EXISTS",
      "inetd_conf_root_600": "$AF_INETD_RES",
      "xinetd_conf_root_600": "$AF_XINETD_RES",
      "xinetd_dir_root_600": "$AF_XINETD_DIR_RES"
    }
  ]
}
EOF
}

# 7. 메인 실행
main() {
    init_path
    detect
    local initial="$DETECT_STATUS"
    remediate
    write_json
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ -n "$BACKUP_FILE" ]; then log_info "$BACKUP_FILE"; fi
}

main
