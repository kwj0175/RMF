#!/bin/bash
# U-01: root 계정 원격접속 제한

# --- 변수 설정 ---
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"

LOG_FILE="$DIR/logs/U-01.log"
JSON_FILE="$DIR/results/U-01.json"
BACKUP_DIR="$DIR/backup/U-01"

RECHECK_MODE="no" # 재점검일 때 출력 일부 숨김

# 점검할 파일
FILE_LOGIN="/etc/pam.d/login"
FILE_SECURETTY="/etc/securetty"
FILE_SSHD="/etc/ssh/sshd_config"

# 서비스 상태 플래그
TELNET_ACTIVE="no"
SSH_ACTIVE="no"
TELNET_ROOT_ALLOWED="no"
SSH_ROOT_ALLOWED="no"

# Telnet 세부 탐지
TELNET_LOGIN_SETTING="unknown"
TELNET_PTS_SETTING="unknown"
SECURETTY_EXISTS="unknown"

# SSH 세부 탐지
SSH_PERMITROOTLOGIN_VAL="unknown"

# 수정 전 상태 저장
BF_SAVED="no"
BF_TELNET_ROOT_ALLOWED="no"
BF_SSH_ROOT_ALLOWED="no"

# 결과 상태
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

# 백업 목록 추적
BACKUP_FILES=()

# 로그 및 결과 디렉터리가 없으면 생성
init_path() {
  mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
}

# 로그 함수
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
    BACKUP_FILES+=("$BACKUP_FILE")
    log_backup "$src -> $name"
  else
    log_backup "$src no backup"
  fi
}

# 1. 점검
detect(){
    log "============================================================"
    log "      [U-01] Restrict remote access to root accounts"
    log "============================================================"
    
    log_info "assessment time: $(date '+%Y-%m-%d %H:%M:%S')" # 시간

    log_info "assessment files: $FILE_LOGIN, $FILE_SECURETTY, $FILE_SSHD" # 점검할 파일
    log "============================================================"

    # Telnet 점검
    TELNET_ACTIVE="no"
    TELNET_ROOT_ALLOWED="no"
    TELNET_LOGIN_SETTING="unknown"
    TELNET_PTS_SETTING="unknown"
    
    if command -v ss >/dev/null 2>&1; then 
        #23번 포트 LISTEN 여부
        if ss -lnt 2>/dev/null | grep -qE '^LISTEN.*(:|[[:space:]])23[[:space:]]'; then
            TELNET_ACTIVE="yes"
            
            # 기본은 안전으로 가정
            TELNET_LOGIN_SETTING="no"
            TELNET_PTS_SETTING="yes" # securetty에 pts/* 없으면 yes(안전)

            # /etc/pam.d/login 파일에서 pam_securetty.so 설정 확인
            if [ -r "$FILE_LOGIN" ] && grep -Eq '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so' "$FILE_LOGIN"; then
                TELNET_LOGIN_SETTING="yes"
            fi

            # /etc/securetty 파일 존재 여부 확인
            if [ -f "$FILE_SECURETTY" ]; then
                SECURETTY_EXISTS="yes"
                # pts/ 항목 확인 -> 있으면 취약
                if grep -Eq '^[[:space:]]*pts/[0-9]+' "$FILE_SECURETTY"; then
                    TELNET_PTS_SETTING="no"
                fi
            else
                # 파일 없음 = pam_securetty가 모든 터미널 허용으로 동작 -> 취약
                SECURETTY_EXISTS="no"
                TELNET_PTS_SETTING="no"
            fi

            # 최종 판정
            if [ "$TELNET_LOGIN_SETTING" = "yes" ] && [ "$TELNET_PTS_SETTING" = "yes" ]; then
                TELNET_ROOT_ALLOWED="no"
            else
                TELNET_ROOT_ALLOWED="yes"
            fi
        fi
    else
        # Telnet 서비스가 비활성화된 경우, 원격 root 로그인은 차단된 것으로 간주
        log_error "ss command not found. Telnet port check skipped."
    fi

    # SSH 점검
    SSH_ACTIVE="no"
    SSH_ROOT_ALLOWED="no"
    SSH_PERMITROOTLOGIN_VAL="unknown"

    if command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet sshd 2>/dev/null || systemctl is-active --quiet ssh 2>/dev/null; then
            SSH_ACTIVE="yes"

            # 1) sshd -T 우선 (실제 적용값)
            local val=""
            if command -v sshd >/dev/null 2>&1; then
                val="$(sshd -T 2>/dev/null | awk '/^permitrootlogin /{print $2; exit}')"
            fi

            # 2) sshd -T 실패 시 sshd_config 파싱
            if [ -z "${val:-}" ] && [ -r "$FILE_SSHD" ]; then
                val="$(grep -Ei '^[[:space:]]*PermitRootLogin[[:space:]]+' "$FILE_SSHD" | tail -n 1 | awk '{print tolower($2)}' || true)"
            fi

            [ -n "${val:-}" ] && SSH_PERMITROOTLOGIN_VAL="$val"

            # permitrootlogin 값 해석
            # 안전: no
            # 그 외(yes/prohibit-password/without-password/forced-commands-only 등): root 직접 로그인이 완전히 차단된 건 아님 → 취약으로 분류
            if [ "${val:-}" = "no" ]; then
                SSH_ROOT_ALLOWED="no"
            else
                SSH_ROOT_ALLOWED="yes"
            fi
        fi
    else
        log_error "systemctl not found. SSH service check skipped."
    fi

    # 수정 전 상태 저장(최초 1회)
    if [ "$BF_SAVED" = "no" ]; then
        BF_TELNET_ROOT_ALLOWED="$TELNET_ROOT_ALLOWED"
        BF_SSH_ROOT_ALLOWED="$SSH_ROOT_ALLOWED"
        BF_SAVED="yes"
    fi

    # 전체 탐지 상태 결정
    DETECT_STATUS="PASS"
    if [ "$TELNET_ROOT_ALLOWED" = "yes" ] || [ "$SSH_ROOT_ALLOWED" = "yes" ]; then
        DETECT_STATUS="FAIL"
    fi

    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect Status: FAIL"
    else
        log_ok "Detect Status: PASS"
    fi

    # Telnet 점검 결과
    log_info "Telnet Active: $TELNET_ACTIVE"
    if [ "$TELNET_ACTIVE" = "yes" ]; then
        if [ "$TELNET_ROOT_ALLOWED" = "yes" ]; then
            log_detected "Telnet Root Login Allowed: YES"
            # 근거
            [ "$TELNET_LOGIN_SETTING" != "unknown" ] && log_detected "pam_securetty.so enforced: $TELNET_LOGIN_SETTING"
            [ "$SECURETTY_EXISTS" != "unknown" ] && log_detected "$FILE_SECURETTY exists: $SECURETTY_EXISTS"
            [ "$TELNET_PTS_SETTING" != "unknown" ] && log_detected "securetty pts/* absent: $TELNET_PTS_SETTING"
        else
            log_ok "Telnet Root Login Allowed: NO"
            # 근거
            [ "$TELNET_LOGIN_SETTING" != "unknown" ] && log_info "pam_securetty.so enforced: $TELNET_LOGIN_SETTING"
            [ "$SECURETTY_EXISTS" != "unknown" ] && log_info "$FILE_SECURETTY exists: $SECURETTY_EXISTS"
            [ "$TELNET_PTS_SETTING" != "unknown" ] && log_info "securetty pts/* absent: $TELNET_PTS_SETTING"
        fi
    else
        log_ok "Telnet Root Login Allowed: NO"
    fi

    # SSH 결과
    if [ "$RECHECK_MODE" != "yes" ]; then
        log_info "SSH Active: $SSH_ACTIVE"
        if [ "$SSH_ACTIVE" = "yes" ]; then
            if [ "$SSH_ROOT_ALLOWED" = "yes" ]; then
                log_detected "SSH Root Login Allowed: YES"
                log_detected "PermitRootLogin: $SSH_PERMITROOTLOGIN_VAL"
            else
                log_ok "SSH Root Login Allowed: NO"
                log_info "PermitRootLogin: $SSH_PERMITROOTLOGIN_VAL"
            fi
        else
            log_ok "SSH Root Login Allowed: NO"
        fi
    fi

    log "==============================================================="
}

# 2. 수정 단계
remediate(){
    local total_fail=0
    DO_REMEDIATE="no"

    # 취약하지 않으면 조치 X
    if [ "$DETECT_STATUS" != "FAIL" ]; then
        log_info "Not vulnerable. Remediation skipped."
        REMEDIATE_STATUS="PASS"
        return 0
    fi

    # 조치 물어보기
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
    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

    if [ "$DO_REMEDIATE" = "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="FAIL"
        log "====================== Remediate Result ======================="
        log_detected "Remediate Status: FAIL"
        log_detected "System remains vulnerable (user skipped remediation)."
        log "==============================================================="
        return 0
    fi

    log "========================= Remediation ========================="

    # 백업
    [ "$TELNET_ROOT_ALLOWED" = "yes" ] && backup "$FILE_LOGIN"
    [ "$TELNET_ROOT_ALLOWED" = "yes" ] && backup "$FILE_SECURETTY"

    [ "$SSH_ROOT_ALLOWED" = "yes" ] && backup "$FILE_SSHD"

    # 패치 결과 ([PATCHED] ...)
    # Telnet 조치
    if [ "$TELNET_ROOT_ALLOWED" = "yes" ]; then
        log_info "Patching Telnet related settings..."

        # pam_securetty.so 라인 주석 해제 또는 추가
        if [ -f "$FILE_LOGIN" ]; then
            if grep -Eq '^[[:space:]]*#[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so' "$FILE_LOGIN"; then
                sed -i -E 's/^[[:space:]]*#[[:space:]]*(auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so)/\1/' "$FILE_LOGIN" || ((total_fail++))
                log_patched "Uncommented pam_securetty.so line in $FILE_LOGIN"
            elif ! grep -Eq '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so' "$FILE_LOGIN"; then
                echo "auth required pam_securetty.so" >> "$FILE_LOGIN" || ((total_fail++))
                log_patched "Added pam_securetty.so line to $FILE_LOGIN"
            else
                log_info "$FILE_LOGIN already enforces pam_securetty.so"
            fi
        else
            log_error "$FILE_LOGIN not found"
            ((total_fail++))
        fi
        
        # securetty에서 pts/* 제거 (파일 없으면 빈 파일 생성)
        if [ -f "$FILE_SECURETTY" ]; then
            sed -i -E '/^[[:space:]]*pts\/[0-9]+/d' "$FILE_SECURETTY" || ((total_fail++))
            log_patched "Removed all pts/* entries in $FILE_SECURETTY"
        else
            touch "$FILE_SECURETTY" || ((total_fail++))
            log_patched "Created empty $FILE_SECURETTY (blocks root login from all terminals)"
        fi
    fi

    # SSH 조치
    if [ "$SSH_ROOT_ALLOWED" = "yes" ]; then
        log_info "Patching SSH PermitRootLogin..."

        if [ -f "$FILE_SSHD" ]; then
            if grep -Eq '^[[:space:]]*#?[[:space:]]*PermitRootLogin' "$FILE_SSHD"; then
                sed -i -E 's/^[[:space:]]*#?[[:space:]]*PermitRootLogin.*/PermitRootLogin no/' "$FILE_SSHD" || ((total_fail++))
                log_patched "$FILE_SSHD: set PermitRootLogin no"
            else
                echo "PermitRootLogin no" >>"$FILE_SSHD" || ((total_fail++))
                log_patched "Appended PermitRootLogin no to $FILE_SSHD"
            fi

            # 서비스 재시작
            if command -v systemctl >/dev/null 2>&1; then
                if systemctl is-active --quiet sshd 2>/dev/null; then
                    systemctl restart sshd 2>/dev/null || ((total_fail++))
                    log_info "sshd restarted"
                elif systemctl is-active --quiet ssh 2>/dev/null; then
                    systemctl restart ssh 2>/dev/null || ((total_fail++))
                    log_info "ssh restarted"
                else
                    log_info "SSH service not active; restart skipped."
                fi
            fi
        else
            log_error "$FILE_SSHD not found"
            ((total_fail++))
        fi
    fi

    # 조치
    RECHECK_MODE="yes"
    detect >/dev/null 2>&1
    RECHECK_MODE="no"


    log "====================== Remediate Result ======================="
    if [ "$DETECT_STATUS" = "PASS" ] && [ $total_fail -eq 0 ]; then
        REMEDIATE_STATUS="PASS"
        log_ok "Remediate Status: PASS"
        log_ok "All required settings are applied."
    else
        REMEDIATE_STATUS="FAIL"
        log_detected "Remediate Status: FAIL"
        log_detected "System still vulnerable or errors occurred."
    fi
    log "==============================================================="
}

# 3. JSON 보고서 생성
write_json() {
  cat >"$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-2", "IA-2", "AC-17"],
    "check_target": "Restrict remote root login",
    "discussion": "Good: Remote terminal services are not used, or if used, direct root login is blocked.\\nVulnerable: When remote terminal services are used, direct root login is permitted.",
    "check_content": "[Telnet]\\n#cat /etc/pam.d/login\\nauth required /lib/security/pam_securetty.so\\n#cat /etc/securetty\\nNo configuration entries for pts/0 ~ pts/x are present.\\n[SSH]\\n#cat /etc/ssh/sshd_config\\nPermitRootLogin no",
    "fix_text": "[Telnet]\\nStep 1) In /etc/securetty, remove or comment out the pts/0 ~ pts/x entries.\\nStep 2) Edit or newly add the /etc/pam.d/login file.\\n(Before) #auth required /lib/security/pam_securetty.so\\n(After) auth required /lib/security/pam_securetty.so\\n[SSH]\\nStep 1) Open /etc/ssh/sshd_config with vi.\\nStep 2) Configure as follows:\\n(Before) #PermitRootLogin yes\\n(After) PermitRootLogin no",
    "payload": {
        "severity": "high",
        "port": [22, 23],
        "service": ["telnet", "ssh"],
        "protocol": ["TCP"],
        "threat":[],
        "TTP": [],
        "files_checked": ["$FILE_LOGIN", "$FILE_SECURETTY", "$FILE_SSHD"]
    },
    "results": [
        {
        "phase": "detect",
        "status": "$DETECT_STATUS",
        "telnet_active": "$TELNET_ACTIVE",
        "telnet_root_allowed": "$BF_TELNET_ROOT_ALLOWED",
        "securetty_exists": "$SECURETTY_EXISTS",
        "ssh_active": "$SSH_ACTIVE",
        "ssh_root_allowed": "$BF_SSH_ROOT_ALLOWED"
        },
        {
        "phase": "remediate",
        "status": "$REMEDIATE_STATUS",
        "telnet_active": "$TELNET_ACTIVE",
        "telnet_root_allowed": "$TELNET_ROOT_ALLOWED",
        "ssh_active": "$SSH_ACTIVE",
        "ssh_root_allowed": "$SSH_ROOT_ALLOWED"
        }
    ]
}
EOF
}


# Main
main() {
    init_path

    if [ "${EUID:-$(id -u)}" -ne 0 ]; then
        log_error "Root privileges are required. Run with sudo."
        exit 1
    fi

    detect

    INITIAL_DETECT_STATUS="$DETECT_STATUS"

    remediate
    write_json

    if [ "${INITIAL_DETECT_STATUS:-$DETECT_STATUS}" = "FAIL" ]; then
        log_info "$LOG_FILE"
        log_info "$JSON_FILE"

        for f in "${BACKUP_FILES[@]}"; do
            log_info "$f"
        done

        log_info "Exit."
    fi

    
}

main