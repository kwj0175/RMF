#!/bin/bash

LOGFILE="/var/log/KISA_LOG/U-01.log"
JSON="/var/log/KISA_RESULT/U-01.json"

mkdir -p "$(dirname "$LOGFILE")" "$(dirname "$JSON")"

OS_NAME=$(uname -s)
TELNET_ACTIVE="no"
SSH_ACTIVE="no"
TELNET_ROOT_ALLOWED="no"
SSH_ROOT_ALLOWED="no"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="PASS"

log () {
    printf '%s\n' "$*" | tee -a "$LOGFILE"
}

err() {
    printf '[ERROR] %s\n' "$*" | tee -a "$LOGFILE" >&2
}

backup() {
    local src="$1"
    local ts
    ts=$(date '+%Y%m%d-%H%M%S')
    local name="${src}.bak.${ts}"

    if [ -f "$src" ]; then
        cp -p "$src" "$name"
        log "[BACKUP] $src -> $name"
    else
        log "[BACKUP] $src 백업 없음"
    fi
}

# 탐지
case "$OS_NAME" in
    SunOS) 
        log "========= [U-01] Solaris 점검 시작 ========="

        log "[INFO] Telnet 점검 대상: /etc/default/login"
        if svcs -H -o state svc:/network/telnet:default 2>/dev/null | grep -q '^online$'; then
            TELNET_ACTIVE="yes"
        elif [ -r /etc/inet/inetd.conf ] && grep -Eq '^[[:space:]]*telnet([[:space:]]|$)' /etc/inet/inetd.conf; then
            TELNET_ACTIVE="yes"
        fi

        if [ "$TELNET_ACTIVE" = "yes" ]; then
            if [ -r /etc/default/login ]; then
                if grep -Eq '^[[:space:]]*CONSOLE[[:space:]]*=[[:space:]]*/dev/console([[:space:]]*#.*)?$' /etc/default/login 2>/dev/null; then
                    TELNET_ROOT_ALLOWED="no"
                else
                    TELNET_ROOT_ALLOWED="yes"
                fi
            else
                TELNET_ROOT_ALLOWED="yes"
            fi
        fi

        log "[INFO] SSH 점검 대상: /etc/ssh/sshd_config"
        if svcs -H -o state svc:/network/ssh:default 2>/dev/null | grep -q '^online$'; then
            SSH_ACTIVE="yes"
        fi

        if [ "$SSH_ACTIVE" = "yes" ] && [ -r /etc/ssh/sshd_config ]; then
            PRL=$(grep -E '^[[:space:]]*PermitRootLogin[[:space:]]+' /etc/ssh/sshd_config | awk '{print tolower($2)}' | tail -n1)
            if [ "$PRL" = "no" ]; then
                SSH_ROOT_ALLOWED="no"
            elif [ -n "$PRL" ]; then
                SSH_ROOT_ALLOWED="yes"
            else
                SSH_ROOT_ALLOWED="yes"
            fi
        fi
    ;;
    Linux) 
        log "========= [U-01] Linux 점검 시작 ========="

        log "[INFO] telnet 점검 대상: /etc/pam.d/login && /etc/securetty"
        if command -v systemctl >/dev/null 2>&1 && \
        { systemctl is-active --quiet telnet.socket 2>/dev/null || \
          systemctl is-active --quiet telnetd.service 2>/dev/null; }; then
            TELNET_ACTIVE="yes"
        elif [ -r /etc/xinetd.d/telnet ] && grep -Eq '^[[:space:]]*disable[[:space:]]*=[[:space:]]*no' /etc/xinetd.d/telnet; then
            TELNET_ACTIVE="yes"
        elif [ -r /etc/inetd.conf ] && \
            grep -Ev '^[[:space:]]*#' /etc/inetd.conf | \
            grep -Eq '^[[:space:]]*telnet([[:space:]]|$)'; then
            TELNET_ACTIVE="yes"
        fi

        PAM_USES="no"
        if [ "$TELNET_ACTIVE" = "yes" ] && [ -r /etc/pam.d/login ]; then
            if grep -Ev '^[[:space:]]*#' /etc/pam.d/login | \
               grep -Eqi '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so([[:space:]]|$)'; then
                PAM_USES="yes"
            fi
        fi

        if [ "$TELNET_ACTIVE" = "yes" ]; then
            if [ "$PAM_USES" = "yes" ]; then
                if [ -r /etc/securetty ] && \
                grep -Ev '^[[:space:]]*#' "/etc/securetty" \
                | grep -Eq '^[[:space:]]*pts/[0-9]+([[:space:]]|$)'; then
                    TELNET_ROOT_ALLOWED="yes"
                else
                    TELNET_ROOT_ALLOWED="no"
                fi
            else
                TELNET_ROOT_ALLOWED="yes"
            fi
        fi

        log "[INFO] SSH 점검 대상: /etc/ssh/sshd_config"
        if command -v systemctl >/dev/null 2>&1; then
            if systemctl is-active --quiet sshd 2>/dev/null || \
               systemctl is-active --quiet ssh 2>/dev/null; then
                SSH_ACTIVE="yes"
            fi
        elif ps -ef | grep -q '[s]shd'; then
            SSH_ACTIVE="yes"
        fi

        if [ "$SSH_ACTIVE" = "yes" ]; then
            VAL="$(sshd -T 2>/dev/null | awk '/^permitrootlogin /{print $2; exit}')"
            if [ "$VAL" = "no" ]; then
                SSH_ROOT_ALLOWED="no"
            else
                SSH_ROOT_ALLOWED="yes"
            fi
        fi
    ;;
    AIX) 
        log "========= [U-01] AIX 점검 시작 ========="

        log "[INFO] Telnet 점검 대상: /etc/security/user"
        if grep -Ev '^[[:space:]]*#' /etc/inetd.conf |
           grep -Eq '^[[:space:]]*telnet([[:space:]]|$)'; then
            if lssrc -s inetd 2>/dev/null | grep -q "active"; then
                TELNET_ACTIVE="yes"
            fi
        fi

        # user파일이 stanza 형식
        if [ "$TELNET_ACTIVE" = "yes" ] && [ -r /etc/security/user ]; then
            VAL="$(awk '/^[[:space:]]*root[[:space:]]*:/,
                 /^[[:space:]]*[A-Za-z0-9_]+[[:space:]]*:/ {
                    if ($0 !~ /^[[:space:]]*#/ && $0 ~ /^[[:space:]]*rlogin[[:space:]]*=/) {
                        line=$0
                        sub(/^[[:space:]]*rlogin[[:space:]]*=[[:space:]]*/, "", line)
                        gsub(/[[:space:]]/, "", line)
                        print tolower(line)
                        exit
                    }
                 }' /etc/security/user)"
            if [ "$VAL" = "false" ]; then
                TELNET_ROOT_ALLOWED="no"
            else
                TELNET_ROOT_ALLOWED="yes"
            fi
        fi

        log "[INFO] SSH 점검 대상: /etc/ssh/sshd_config"
        if ps -ef | grep -q '[s]shd'; then
            SSH_ACTIVE="yes"
        fi

        if [ "$SSH_ACTIVE" = "yes" ]; then
            VAL="$(sshd -T 2>/dev/null | awk '/^permitrootlogin /{print $2; exit}')"
            if [ "$VAL" = "no" ]; then
                SSH_ROOT_ALLOWED="no"
            else
                SSH_ROOT_ALLOWED="yes"
            fi
        fi
    ;;
    HP-UX) 
        log "========= [U-01] HP-UX 점검 시작 ========="

        log "[INFO] Telnet 점검 대상: /etc/securetty"
        if grep -Ev '^[[:space:]]*#' /etc/inetd.conf |
           grep -Eq '^[[:space:]]*telnet([[:space:]]|$)'; then
            if ps -ef | grep -q '[i]netd'; then
                TELNET_ACTIVE="yes"
            fi
        fi

        if [ "$TELNET_ACTIVE" = "yes" ]; then
            if [ -r /etc/securetty ]; then
                if grep -Ev '^[[:space:]]*#' /etc/securetty | \
                grep -Eq '^[[:space:]]*console([[:space:]]|$)'; then
                    TELNET_ROOT_ALLOWED="no"
                else
                    TELNET_ROOT_ALLOWED="yes"
                fi
            else
                TELNET_ROOT_ALLOWED="yes"
            fi
        fi 

        log "[INFO] SSH 점검 대상: /etc/ssh/sshd_config"
        if ps -ef | grep -q '[s]shd'; then
            SSH_ACTIVE="yes"
        fi

        if [ "$SSH_ACTIVE" = "yes" ]; then
            VAL="$(sshd -T 2>/dev/null | awk '/^permitrootlogin /{print $2; exit}')"
            if [ "$VAL" = "no" ]; then
                SSH_ROOT_ALLOWED="no"
            else
                SSH_ROOT_ALLOWED="yes"
            fi
        fi
    ;;
    *)  err "UNSUPPORTED OS: $OS_NAME" >&2; exit 1 ;;     # 위 네가지 OS에 해당하지 않는 모든 OS는 표준 오류로 메시지 출력하고 종료
esac    # case 구문 종료

log "--------- 탐지 결과 ---------"
log "[RESULT] Telnet 활성화: $TELNET_ACTIVE"
log "[RESULT] Telnet 원격 root 로그인 활성화: $TELNET_ROOT_ALLOWED"
log "[RESULT] SSH 활성화: $SSH_ACTIVE"
log "[RESULT] SSH 원격 root 로그인 활성화: $SSH_ROOT_ALLOWED"
log "----------------------------"

# 수정
if [ "$TELNET_ROOT_ALLOWED" = "yes" ] || [ "$SSH_ROOT_ALLOWED" = "yes" ]; then
    case "$OS_NAME" in
        SunOS)
            FILE_TELNET="/etc/default/login"
            if [ "$TELNET_ROOT_ALLOWED" = "yes" ]; then
                backup "$FILE_TELNET"
                TMP_TELNET="$(mktemp /tmp/login.xxxxxx)"
                awk 'BEGIN { done=0 }
                /^[[:space:]]*#?[[:space:]]*CONSOLE[[:space:]]*=/ {
                    print "CONSOLE=/dev/console"; done=1; next
                }
                { print }
                END { if (done==0) print "CONSOLE=/dev/console" }' "$FILE_TELNET" > "$TMP_TELNET" && cat "$TMP_TELNET" > "$FILE_TELNET"
                rm -f "$TMP_TELNET"
                log "[RESULT] $FILE_TELNET: CONSOLE=/dev/console 수정 완료"
                TELNET_ROOT_ALLOWED="no"
            fi

            FILE_SSH="/etc/ssh/sshd_config"
            if [ "$SSH_ROOT_ALLOWED" = "yes" ]; then
                backup "$FILE_SSH"
                TMP_SSH="$(mktemp /tmp/sshd_config.xxxxxx)"
                awk 'BEGIN { done=0 }
                /^[[:space:]]*#?[[:space:]]*PermitRootLogin[[:space:]]+/ {
                    print "PermitRootLogin no"; done=1; next
                }
                { print }
                END { if (done==0) print "PermitRootLogin no" }' "$FILE_SSH" > "$TMP_SSH" && cat "$TMP_SSH" > "$FILE_SSH"
                rm -f "$TMP_SSH"
                log "[RESULT] $FILE_SSH: PermitRootLogin no 수정 완료"
                SSH_ROOT_ALLOWED="no"
            fi
        ;;
        Linux)
            if [ "$TELNET_ROOT_ALLOWED" = "yes" ]; then
                backup "/etc/securetty"
                sed -i '/^[[:space:]]*pts\/[0-9]\+[[:space:]]*$/d' /etc/securetty
                log "[RESULT] /etc/securetty: pts/* 설정 제거 완료"

                backup "/etc/pam.d/login"
                if grep -Eq '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so([[:space:]]|$)' "/etc/pam.d/login"; then
                    TELNET_ROOT_ALLOWED="no"
                elif grep -Eq '^[[:space:]]*#.*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so' "/etc/pam.d/login"; then
                    sed -i 's/^[[:space:]]*#\([[:space:]]*auth[[:space:]]\+\(required\|requisite\)[[:space:]]\+.*pam_securetty\.so.*\)/\1/' "/etc/pam.d/login"
                    log "[RESULT] /etc/pam.d/login: pam_securetty.so 주석 해제 완료"
                    TELNET_ROOT_ALLOWED="no"
                else
                    echo 'auth required pam_securetty.so' >> "/etc/pam.d/login"
                    log "[RESULT] /etc/pam.d/login: pam_securetty.so 수정 완료"
                    TELNET_ROOT_ALLOWED="no"
                fi
            fi

            if [ "$SSH_ROOT_ALLOWED" = "yes" ]; then
                backup "/etc/ssh/sshd_config"
                if grep -Eq '^[[:space:]]*#?[[:space:]]*PermitRootLogin[[:space:]]+' /etc/ssh/sshd_config; then
                    sed -i 's/^[[:space:]]*#\?[[:space:]]*PermitRootLogin[[:space:]]\+.*/PermitRootLogin no/' /etc/ssh/sshd_config
                    log "[RESULT] /etc/ssh/sshd_config: PermitRootLogin no 수정 완료"
                    SSH_ROOT_ALLOWED="no"
                else
                    echo "PermitRootLogin no" >> /etc/ssh/sshd_config
                    log "[RESULT] /etc/ssh/sshd_config: PermitRootLogin no 수정 완료"
                    SSH_ROOT_ALLOWED="no"
                fi
            fi
        ;;
        AIX)
            if [ "$TELNET_ROOT_ALLOWED" = "yes" ]; then
                FILE_TELNET="/etc/security/user"
                backup "$FILE_TELNET"
                TMP_TELNET="$(mktemp /tmp/user.xxxxxx)"
                awk 'BEGIN { inroot=0; set=0 }
                /^[[:space:]]*root[[:space:]]*:/ { inroot=1; print; next }
                inroot && /^[[:space:]]*rlogin[[:space:]]*=/ {
                    print "     rlogin = false"
                    set=1
                    next
                }
                inroot && /^[[:space:]]*[A-Za-z0-9_]+[[:space:]]*:/ {
                    if (set==0) print "     rlogin = false"
                    inroot=0
                    print
                    next
                }
                { print }
                END { if (inroot && set==0) print "     rlogin = false" }' "$FILE_TELNET" > "$TMP_TELNET" && cat "$TMP_TELNET" > "$FILE_TELNET"
                rm -f "$TMP_TELNET"
                log "[RESULT] $FILE_TELNET: rlogin = false 수정 완료"
                TELNET_ROOT_ALLOWED="no"
            fi

            FILE_SSH="/etc/ssh/sshd_config"
            if [ "$SSH_ROOT_ALLOWED" = "yes" ]; then
                backup "$FILE_SSH"
                TMP_SSH="$(mktemp /tmp/sshd_config.xxxxxx)"
                awk 'BEGIN { done=0 }
                /^[[:space:]]*#?[[:space:]]*PermitRootLogin[[:space:]]+/ {
                    print "PermitRootLogin no"; done=1; next
                }
                { print }
                END { if (done==0) print "PermitRootLogin no" }' "$FILE_SSH" > "$TMP_SSH" && cat "$TMP_SSH" > "$FILE_SSH"
                rm -f "$TMP_SSH"
                log "[RESULT] $FILE_SSH: PermitRootLogin no 수정 완료"
                SSH_ROOT_ALLOWED="no"
            fi
        ;;
        HP-UX)
            if [ "$TELNET_ROOT_ALLOWED" = "yes" ]; then
                FILE_TELNET="/etc/securetty"
                backup "$FILE_TELNET"
                TMP_TELNET="$(mktemp /tmp/securetty.xxxxxx)"
                if [ ! -e /etc/securetty ]; then
                    mkdir -p $(dirname "$FILE_TELNET")
                fi
                echo "console" > "$TMP_TELNET"
                cat "$TMP_TELNET" > "$FILE_TELNET"
                rm -f "$TMP_TELNET"
                log "[RESULT] $FILE_TELNET: console 수정 완료"
                TELNET_ROOT_ALLOWED="no"
            fi

            FILE_SSH="/etc/ssh/sshd_config"
            if [ "$SSH_ROOT_ALLOWED" = "yes" ]; then
                backup "$FILE_SSH"
                TMP_SSH="$(mktemp /tmp/sshd_config.xxxxxx)"
                awk 'BEGIN { done=0 }
                /^[[:space:]]*#?[[:space:]]*PermitRootLogin[[:space:]]+/ {
                    print "PermitRootLogin no"; done=1; next
                }
                { print }
                END { if (done==0) print "PermitRootLogin no" }' "$FILE_SSH" > "$TMP_SSH" && cat "$TMP_SSH" > "$FILE_SSH"
                rm -f "$TMP_SSH"
                log "[RESULT] $FILE_SSH: PermitRootLogin no 수정 완료"
                SSH_ROOT_ALLOWED="no"
            fi
        ;;
    esac
else
    DETECT_STATUS="PASS"
fi

if [ "$TELNET_ROOT_ALLOWED" = "no" ] && [ "$SSH_ROOT_ALLOWED" = "no" ]; then
    REMEDIATE_STATUS="PASS"
fi

RUN_ID="$(date '+%Y-%m-%dT%H:%M:%S%z')-$$"
cat > "$JSON" <<EOF 
{
    "run_id": "$RUN_ID",
    "control_family": "AC-15",
    "check_target": "원격 root 로그인 허용 여부",
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "telnet_active": "$TELNET_ACTIVE",
            "telnet_root_allowed": "$TELNET_ROOT_ALLOWED",
            "ssh_active": "$SSH_ACTIVE",
            "ssh_root_allowed": "$SSH_ROOT_ALLOWED"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS"
        }
    ]
}
EOF