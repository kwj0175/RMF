#!/bin/bash
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-57.log"
JSON_FILE="$DIR/results/U-57.json"
BACKUP_DIR="$DIR/backup/U-57"
BACKUP_FILE=""
BACKUP_MADE="no"

PASSWD_FILE="/etc/passwd"
DETECTED_HOMES=()
BF_DETECT_HOMES_STR=""
BF_REMEDIATE_HOMES_STR=""

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"

init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")"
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
      BACKUP_MADE="yes"
  else
      log_backup "$src no backup"
  fi
}

# 홈 디렉터리 1개에 대해 취약 여부 판정
check_one_home() {
    local USERNAME="$1"
    local HOME_DIR="$2"
    local OWNER_SET="yes"
    local WRITE_SET="yes"

    [ -d "$HOME_DIR" ] || return

    local OWNER PERM_NUM PERM_STR U_PERM G_PERM O_PERM
    OWNER=$(stat -c "%U" -- "$HOME_DIR" 2>/dev/null) || return
    PERM_NUM=$(stat -c "%a" -- "$HOME_DIR" 2>/dev/null) || return
    PERM_STR=$(stat -c "%A" -- "$HOME_DIR" 2>/dev/null) || return

    PERM_NUM=${PERM_NUM: -3}
    U_PERM=${PERM_NUM:0:1}
    G_PERM=${PERM_NUM:1:1}
    O_PERM=${PERM_NUM:2:1}

    [ "$OWNER" = "$USERNAME" ] || OWNER_SET="no"

    if (( (10#$G_PERM & 2) != 0 || (10#$O_PERM & 2) != 0 )); then
        WRITE_SET="no"
    fi

    if [ "$OWNER_SET" = "no" ] || [ "$WRITE_SET" = "no" ]; then
        DETECT_STATUS="FAIL"
        DETECTED_HOMES+=("${USERNAME}:${HOME_DIR}")   # <- 여기만이라도 반드시 수정
    fi
}

# 취약한 홈 디렉터리 자동 조치
fix_one_home() {
    local remaining=()   # 패치 실패한 항목만 다시 담을 배열

    for entry in "${DETECTED_HOMES[@]}"; do
        local USERNAME=${entry%%:*}
        local HOME_DIR=${entry#*:}
        local ok="yes"

        # 1) 소유자 수정
        if chown "${USERNAME}:${USERNAME}" "$HOME_DIR" 2>/dev/null; then
            log_patched "USER=${USERNAME}, HOME=${HOME_DIR} patched"
        else
            log_error "USER=${USERNAME}, HOME=${HOME_DIR} chown failed"
            ok="no"
        fi

        # 2) 권한 수정 (group/other write 제거)
        if chmod go-w "$HOME_DIR" 2>/dev/null; then
            log_patched "USER=${USERNAME}, HOME=${HOME_DIR} write permission deleted"
        else
            log_error "USER=${USERNAME}, HOME=${HOME_DIR} chmod failed"
            ok="no"
        fi

        if [ "$ok" = "no" ]; then
            remaining+=("$entry")
        fi
    done

    DETECTED_HOMES=("${remaining[@]}")
}

detect() {
    log "============================================================="
    log "\t[U-57] Home directory owner and permission setting"
    log "============================================================="
    log_info $TS
    log_info "assessment file: $PASSWD_FILE"
    # UID 범위 읽기 (일반 사용자 범위)
    UID_MIN=$(awk '/^UID_MIN/ {print $2}' /etc/login.defs 2>/dev/null)
    UID_MAX=$(awk '/^UID_MAX/ {print $2}' /etc/login.defs 2>/dev/null)
    [ -z "$UID_MIN" ] && UID_MIN=1000
    [ -z "$UID_MAX" ] && UID_MAX=60000

    while IFS=: read -r USERNAME PASSWD UID_NUM GID_NUM GECOS HOME_DIR LOGIN_SHELL
    do
        # 일반 사용자 범위만 대상
        if [ "$UID_NUM" -lt "$UID_MIN" ] || [ "$UID_NUM" -gt "$UID_MAX" ]; then
            continue
        fi

        # 로그인 불가 계정은 점검 대상에서 제외
        [ "$LOGIN_SHELL" = "/usr/sbin/nologin" ] && continue
        [ "$LOGIN_SHELL" = "/sbin/nologin" ] && continue
        [ "$LOGIN_SHELL" = "/bin/false" ] && continue

        # 홈 디렉터리 점검
        check_one_home "$USERNAME" "$HOME_DIR"

    done < /etc/passwd

    BF_DETECT_STATUS=$DETECT_STATUS
    BF_DETECT_HOMES_STR=$(IFS=,; printf '%s' "${DETECTED_HOMES[*]}")

    log "\n======================= Detect Result ======================="
    if [[ "$DETECT_STATUS" == "FAIL" ]]; then
        log_detected "Detect status: $DETECT_STATUS"
        printf '%s\n' "${DETECTED_HOMES[@]}" | while IFS= read -r f; do
            log_detected "Detected home directory: $f"
        done
    else
        log_ok "Detect status: $DETECT_STATUS"
        log_ok "Detected home directory: None"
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
            *)       DO_REMEDIATE="no"  ;;
        esac
    fi

    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"
        BF_REMEDIATE_HOMES_STR="$BF_DETECT_HOMES_STR"
        log "\n===================== Remediate Result ======================"
        log_info "Remediate Status: $REMEDIATE_STATUS"
        printf '%s\n' "${DETECTED_HOMES[@]}" | while IFS= read -r f; do
            log_info "Vulnerable home directory: $f"
        done
        log "=============================================================\n"
        return
    fi

    fix_one_home

    if [ "${#DETECTED_HOMES[@]}" -eq 0 ]; then
        REMEDIATE_STATUS="PASS"
    else
        REMEDIATE_STATUS="FAIL"
    fi
    
    BF_REMEDIATE_HOMES_STR=$(IFS=,; printf '%s' "${DETECTED_HOMES[*]}")

    log "\n===================== Remediate Result ======================"
    if [[ "$REMEDIATE_STATUS" == "FAIL" ]]; then
        log_detected "Remediate status: $REMEDIATE_STATUS"
        printf '%s\n' "${DETECTED_HOMES[@]}" | while IFS= read -r f; do
            log_detected "Detected home directory: $f"
        done
    else
        log_ok "Remediate status: $REMEDIATE_STATUS"
        log_ok "Detected home directory: None"
    fi
    log "=============================================================\n"
}

write_json() {
cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["SC-7", "AC-3"],
    "check_target": "Home directory owner and permission setting",
    "discussion": "Compliant (Good): The home directory is owned by the corresponding account, and write permissions for other users are removed. Vulnerable: The home directory is not owned by the corresponding account, and write permissions for other users are granted.",
    "check_content": "Check each user’s home directory from the /etc/passwd file, then verify the owner and permissions. # cat /etc/passwd # ls -ald <user-home-directory>",
    "fix_text": "Change the owner and permissions of the user’s home directory listed in /etc/passwd. # chown <user_name> <user_home_directory> # chmod o-w <user_home_directory>",
    "payload": {
        "severity": "medium",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["unauthorized modification", "privilege escalation", "service disruption"],
        "TTP": [],
        "files_checked": ["$PASSWD_FILE"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "vuln_home_dirs": "$BF_DETECT_HOMES_STR"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "remaining_vuln_dirs": "$BF_REMEDIATE_HOMES_STR"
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
    log_info "Log:    $LOG_FILE"
    log_info "Result: $JSON_FILE"
    [ "$BACKUP_MADE" = "yes" ] && log_info "Backup: $BACKUP_FILE" || true
}

main
