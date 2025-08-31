#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"     
DIR="$(cd "$(dirname "$0")" && pwd)"
LOGFILE="$DIR/KISA_LOG/U-01.log"
JSON="$DIR/KISA_RESULT/U-01.json"

mkdir -p "$(dirname "$LOGFILE")" "$(dirname "$JSON")"

FILE_LOGIN="/etc/pam.d/login"
FILE_SECURETTY="/etc/securetty"
FILE_SSHD="/etc/ssh/sshd_config"

TELNET_ACTIVE="no"
SSH_ACTIVE="no"
TELNET_ROOT_ALLOWED="no"
SSH_ROOT_ALLOWED="no"

DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

RED=$'\e[1;31m'
GREEN=$'\e[1;32m'
BOLD=$'\e[1m'
RESET=$'\e[0m'

log () {
    printf '%s\n' "$*" | tee -a "$LOGFILE"
}

err() {
    printf "${RED}[ERROR] %s${RESET}\n" "$*" | tee -a "$LOGFILE" >&2
}

backup() {
    local src="$1"
    local name="${src}.bak.${TS}"

    if [ -f "$src" ]; then
        cp -p "$src" "$name"
        log "$BOLD[BACKUP]$RESET $src -> $name"
    else
        log "$BOLD[BACKUP]$RESET $src 백업 없음"
    fi
}

log "$BOLD============= [U-01] Linux 점검 시작 =============$RESET"

log "$BOLD[INFO]$RESET telnet 점검 대상: $FILE_LOGIN && $FILE_SECURETTY"

if ss -ltnp 2>/dev/null | grep -q ':23'; then
    TELNET_ACTIVE="yes"
fi

if [ "$TELNET_ACTIVE" = "yes" ]; then
    LOGIN_SETTING="no"
    if [ -r "$FILE_LOGIN" ] && \
        grep -Eq "^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so([[:space:]]|$)" "$FILE_LOGIN"; then
        LOGIN_SETTING="yes"
    fi
    
    PTS_SETTING="yes"
    if [ -r "$FILE_SECURETTY" ] && \
        grep -Ev '^[[:space:]]*#' "$FILE_SECURETTY" | \
        grep -Eq '^[[:space:]]*pts/[0-9]+[[:space:]]*$'; then
        PTS_SETTING="no"
    fi

    if [ "$LOGIN_SETTING" = "yes" ] && [ "$PTS_SETTING" = "yes" ]; then
        TELNET_ROOT_ALLOWED="no"
    else
        TELNET_ROOT_ALLOWED="yes"
    fi
fi

log "$BOLD[INFO]$RESET SSH 점검 대상: $FILE_SSHD"
if systemctl is-active --quiet sshd 2>/dev/null || \
    systemctl is-active --quiet ssh 2>/dev/null; then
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

if [ "$TELNET_ROOT_ALLOWED" = "no" ] && [ "$SSH_ROOT_ALLOWED" = "no" ]; then
    DETECT_STATUS="PASS"
fi

log "------------- 탐지 결과 -------------"
log "$BOLD[RESULT]$RESET Telnet 활성화: $TELNET_ACTIVE"
log "$BOLD[RESULT]$RESET Telnet 원격 root 로그인 활성화: $TELNET_ROOT_ALLOWED"
log "$BOLD[RESULT]$RESET SSH 활성화: $SSH_ACTIVE"
log "$BOLD[RESULT]$RESET SSH 원격 root 로그인 활성화: $SSH_ROOT_ALLOWED"
log "------------------------------------"

BF_TELNET_ROOT_ALLOWED=$TELNET_ROOT_ALLOWED
BF_SSH_ROOT_ALLOWED=$SSH_ROOT_ALLOWED

if [ "$DETECT_STATUS" = "FAIL" ]; then
    if [ "$TELNET_ROOT_ALLOWED" = "yes" ]; then
        backup "$FILE_LOGIN"
        if grep -Eq '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so([[:space:]]|$)' "$FILE_LOGIN"; then
            log "$BOLD[RESULT]$RESET pam_securetty.so 설정 되어있습니다."
            TELNET_ROOT_ALLOWED="no"
        elif grep -Eq '^[[:space:]]*#.*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so' "$FILE_LOGIN"; then
            sed -Ei 's/^[[:space:]]*#([[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so.*)/\1/' "$FILE_LOGIN"
            log "$GREEN[RESULT] $FILE_LOGIN: pam_securetty.so 주석 해제 완료$RESET"
            TELNET_ROOT_ALLOWED="no"
        else
            echo 'auth required pam_securetty.so' >> "$FILE_LOGIN"
            log "$GREEN[RESULT] $FILE_LOGIN: pam_securetty.so 삽입 완료$RESET"
            TELNET_ROOT_ALLOWED="no"
        fi
        
        if [ ! -e "$FILE_SECURETTY" ]; then
            log "$BOLD[RESULT]$RESET $FILE_SECURETTY 파일이 존재하지 않으므로 pts/* 제거 불필요"
        else
            backup "$FILE_SECURETTY"
            sed -i '/^[[:space:]]*pts\/[0-9]\+[[:space:]]*$/d' "$FILE_SECURETTY"
            log "$GREEN[RESULT] $FILE_SECURETTY: pts/* 설정 제거 완료$RESET"
        fi
    fi

    if [ "$SSH_ROOT_ALLOWED" = "yes" ]; then
        backup "$FILE_SSHD"
        if grep -Eq '^[[:space:]]*#?[[:space:]]*PermitRootLogin[[:space:]]+' "$FILE_SSHD"; then
            sed -i 's/^[[:space:]]*#\?[[:space:]]*PermitRootLogin[[:space:]]\+.*/PermitRootLogin no/' "$FILE_SSHD"
            log "$GREEN[RESULT] $FILE_SSHD: PermitRootLogin no 주석 해제 완료$RESET"
            SSH_ROOT_ALLOWED="no"
        else
            echo "PermitRootLogin no" >> "$FILE_SSHD"
            log "$GREEN[RESULT] $FILE_SSHD: PermitRootLogin no 삽입 완료$RESET"
            SSH_ROOT_ALLOWED="no"
        fi
    fi
else
    log "$GREEN[RESULT] 원격 ROOT 로그인 차단이 되어있습니다.$RESET"
fi

if [ "$TELNET_ROOT_ALLOWED" = "no" ] && [ "$SSH_ROOT_ALLOWED" = "no" ]; then
    REMEDIATE_STATUS="PASS"
fi

cat > "$JSON" <<EOF 
{
    "date": "$TS",
    "control_family": "AC-15",
    "check_target": "원격 root 로그인 허용 여부",
    "files_checked": [
        "$FILE_LOGIN",
        "$FILE_SECURETTY",
        "$FILE_SSHD"
    ],
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "telnet_active": "$TELNET_ACTIVE",
            "telnet_root_allowed": "$BF_TELNET_ROOT_ALLOWED",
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