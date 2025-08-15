#!/bin/bash

OS_NAME=$(uname -s)
TELNET_ACTIVE="no"
SSH_ACTIVE="no"
TELNET_ROOT_ALLOWED="no"
SSH_ROOT_ALLOWED="no"

# 탐지
case "$OS_NAME" in
    SunOS) 
        echo "========= Solaris U-01 점검 시작 ========="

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
        echo "========= Linux U-01 점검 시작 =========";

        if command -v systemctl >/dev/null 2>&1 && \
        { systemctl is-active --quiet telnet.socket 2>/dev/null || \
          systemctl is-active --quiet telnetd.service 2>/dev/null; }; then
            TELNET_ACTIVE="yes"
        elif [ -r /etc/xinetd.d/telnet ] && grep -Eq '^[[:space:]]*disable[[:space:]]*=[[:space:]]*no' /etc/xinetd.d/telnet; then
            TELNET_ACTIVE="yes"
        elif [ -r /etc/inetd.conf ] && grep -Eq '^[[:space:]]*telnet([[:space:]]|$)' /etc/inetd.conf; then
            TELNET_ACTIVE="yes"
        fi

        PAM_USES="no"
        if [ "$TELNET_ACTIVE" = "yes" ] && [ -r /etc/pam.d/login ]; then
            if grep -Ev '^[[:space:]]*#' /etc/pam.d/login \
               | grep -Eqi '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so([[:space:]]|$)'; then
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

        if command -v systemctl >/dev/null 2>&1; then
            if systemctl is-active --quiet sshd 2>dev/null || \
               systemctl is-active --quiet ssh 2>dev/null; then
                SSH_ACTIVE="yes"
            fi
        elif ps -ef | grep -q '[s]shd'; then
            SSH_ACTIVE="yes"
        fi

        if [ "$SSH_ACTIVE" = "yes" ] && [ -r /etc/ssh/sshd_config ]; then
            PRL=$(grep -Eq "^[[:space:]]*PermitRootLogin[[:space:]]+" /etc/ssh/sshd_config | awk '{print tolower($2)}' | tail -n1)
            if [ "$PRL" = "no" ]; then
                SSH_ROOT_ALLOWED="no"
            elif [ -n "$PRL" ]; then
                SSH_ROOT_ALLOWED="yes"
            else
                SSH_ROOT_ALLOWED="yes"
            fi
        fi

        # if [ "$SSH_ACTIVE" = "yes" ] && [ -r /etc/ssh/sshd_config ]; then
        #     # 명시적으로 yes일 때만 허용 (주석/공백/주석문 허용)
        #     if grep -Eq '^[[:space:]]*PermitRootLogin[[:space:]]+yes([[:space:]]*#.*)?$' /etc/ssh/sshd_config; then
        #         SSH_ROOT_ALLOWED="yes"
        #     else
        #         SSH_ROOT_ALLOWED="no"
        #     fi
        # fi
    ;;
    AIX) 
    echo "========= AIX U-01 점검 시작 =========";
    ;;
    HP-UX) 
    echo "========= HP-UX U-01 점검 시작 =========";
    ;;
    *)  echo "UNSUPPORTED OS: $OS_NAME" >&2; exit 1 ;;     # 위 네가지 OS에 해당하지 않는 모든 OS는 표준 오류로 메시지 출력하고 종료
esac    # case 구문 종료

# 수정
case "$OS_NAME" in
    SunOS)
        # telnet 수정
        if [ "$TELNET_ACTIVE" = "yes" ]; then
            if grep -q "^[[:space:]]*#*[[:space:]]*CONSOLE=/dev/console" "/etc/default/login"; then
                sed -i 's/^[[:space:]]*#*[[:space:]]*CONSOLE=\/dev\/console/CONSOLE=\/dev\/console/' "/etc/default/login"
                echo "[INFO] 기존 주석을 해제했습니다."
            else
                echo "CONSOLE=/dev/console" >> "/etc/default/login"
                echo "[INFO] CONSOLE=/dev/console 라인을 추가했습니다."
            fi
        fi
    ;;
    Linux)
    AIX)
    HP-UX)
esac