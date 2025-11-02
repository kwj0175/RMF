#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         # 점검 실행 날짜(KST) EX: 2025-08-29T00:00:00+0900
DIR="$(cd "$(dirname "$0")" && pwd)"        # 점검 스크립트가 위치한 경로
LOGFILE="$DIR/KISA_LOG/U-01.log"            # 로그 파일 저장 경로 및 파일명
JSON="$DIR/KISA_RESULT/U-01.json"           # 결과 파일 저장 경로 및 파일명(json형식)

mkdir -p "$(dirname "$LOGFILE")" "$(dirname "$JSON")"       # 로그, 결과 파일의 상위 디렉터리가 없으면 생성

## 점검 할 파일명
FILE_LOGIN="/etc/pam.d/login"
FILE_SECURETTY="/etc/securetty"
FILE_SSHD="/etc/ssh/sshd_config"

## 서비스 활성화 여부 및 원격 root 로그인 허용 여부 플래그
TELNET_ACTIVE="no"
SSH_ACTIVE="no"
TELNET_ROOT_ALLOWED="no"
SSH_ROOT_ALLOWED="no"

## 보안 점검 시 탐색 후, 수정 후 PASS/FAIL 기록
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

## ANSI 코드
RED=$'\e[1;31m'         # BOLD + RED 
GREEN=$'\e[1;32m'       # BOLD + GREEN
BOLD=$'\e[1m'           # BOLD
RESET=$'\e[0m'          # 원래 글씨로 전환

## 화면에 출력한 내용 그대로 log 파일로 저장
log () {
    printf '%s\n' "$*" | tee -a "$LOGFILE"
}

## 표준 에러로 출력 후 log 파일에 저장
err() {
    printf "${RED}[ERROR] %s${RESET}\n" "$*" | tee -a "$LOGFILE" >&2
}

## 백업 파일 생성 EX: /etc/securetty -> /etc/securetty.bak.20250829-000000
backup() {
    local src="$1"
    local ts
    ts=$(date '+%Y%m%d-%H%M%S')
    local name="${src}.bak.${ts}"

    if [ -f "$src" ]; then
        cp -p "$src" "$name"
        log "$BOLD[BACKUP]$RESET $src -> $name"
    else
        log "$BOLD[BACKUP]$RESET $src no backup"        # 파일이 아니면 백업 없음
    fi
}

log "$BOLD============= [U-01] Linux Security Assessment =============$RESET"
log "$BOLD[INFO]$RESET telnet assessment files: $FILE_LOGIN && $FILE_SECURETTY"

## TCP/23번 포트 LISTENING이면 TELNET 서비스 활성화로 판단
if ss -ltn '( sport = :23 )' 2>/dev/null | grep -q .; then
    TELNET_ACTIVE="yes"
fi

if [ "$TELNET_ACTIVE" = "yes" ]; then
    ## auth required pam_securetty.so
    ## auth requisite pam_securetty.so 
    ## 위 두 가지중 하나라도 있으면 안전한 login setting이 되어있다고 판단
    LOGIN_SETTING="no"
    if [ -r "$FILE_LOGIN" ] && \
        grep -Eq "^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so([[:space:]]|$)" "$FILE_LOGIN"; then
        LOGIN_SETTING="yes"
    fi
    
    ## pts/로 시작하는 문장이 하나라도 있으면 안전한 pts setting이 되어있지 않다고 판단
    ## 주석은 제외하고 찾음
    PTS_SETTING="yes"
    if [ -r "$FILE_SECURETTY" ] && \
        grep -Ev '^[[:space:]]*#' "$FILE_SECURETTY" | \
        grep -Eq '^[[:space:]]*pts/[0-9]+[[:space:]]*$'; then
        PTS_SETTING="no"
    fi

    ## login setting과 pts setting 둘 다 안전한 세팅이 되어 있을 때만
    ## telnet을 이용한 원격 root 로그인이 차단 되어 있다고 판단
    if [ "$LOGIN_SETTING" = "yes" ] && [ "$PTS_SETTING" = "yes" ]; then
        TELNET_ROOT_ALLOWED="no"
    else
        TELNET_ROOT_ALLOWED="yes"
    fi
fi

## systemctl을 이용하여 sshd 또는 ssh가 activate이면 SSH 서비스 활성화 되어있다고 판단
log "$BOLD[INFO]$RESET SSH assessment files: $FILE_SSHD"
if systemctl is-active --quiet sshd 2>/dev/null || \
    systemctl is-active --quiet ssh 2>/dev/null; then
    SSH_ACTIVE="yes"
fi

if [ "$SSH_ACTIVE" = "yes" ]; then
    ## openSSH를 이용하여 permitrootlogin 뒤에 값이 no이면
    ## ssh를 이용한 원격 root 로그인이 차단 되어 있다고 판단
    VAL="$(sshd -T 2>/dev/null | awk '/^permitrootlogin /{print $2; exit}')"
    if [ "$VAL" = "no" ]; then
        SSH_ROOT_ALLOWED="no"
    else
        SSH_ROOT_ALLOWED="yes"
    fi
fi

## telnet, ssh를 이용한 원격 root 로그인이 둘 다 허용되지 않으면 보안 점검 PASS
if [ "$TELNET_ROOT_ALLOWED" = "no" ] && [ "$SSH_ROOT_ALLOWED" = "no" ]; then
    DETECT_STATUS="PASS"
fi

log "------------- Detect Result -------------"
log "$BOLD[RESULT]$RESET Telnet activation: $TELNET_ACTIVE"
log "$BOLD[RESULT]$RESET Telnet remote root login enabled: $TELNET_ROOT_ALLOWED"
log "$BOLD[RESULT]$RESET SSH activation: $SSH_ACTIVE"
log "$BOLD[RESULT]$RESET SSH remote root login enabled: $SSH_ROOT_ALLOWED"
log "------------------------------------"

## 탐지 결과 임시 저장
BF_TELNET_ROOT_ALLOWED=$TELNET_ROOT_ALLOWED
BF_SSH_ROOT_ALLOWED=$SSH_ROOT_ALLOWED

if [ "$DETECT_STATUS" = "FAIL" ]; then
    if [ "$TELNET_ROOT_ALLOWED" = "yes" ]; then
        ## auth required pam_securetty.so
        ## auth requisite pam_securetty.so
        ## 위 설정이 없으면 수정 시작
        if grep -Eq '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so([[:space:]]|$)' "$FILE_LOGIN"; then
            log "$BOLD[RESULT]$RESET Already set pam_securetty.so "
            TELNET_ROOT_ALLOWED="no"
        else
            backup "$FILE_LOGIN"
            ## 해당 문장이 주석이 되어있으면 주석 제거
            if grep -Eq '^[[:space:]]*#.*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so' "$FILE_LOGIN"; then
                sed -Ei 's/^[[:space:]]*#([[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so.*)/\1/' "$FILE_LOGIN"
                log "$GREEN[RESULT] $FILE_LOGIN: Uncommented pam_securetty.so$RESET"
                TELNET_ROOT_ALLOWED="no"
            else
                ## 없으면 새로 삽입
                echo 'auth required pam_securetty.so' >> "$FILE_LOGIN"
                log "$GREEN[RESULT] $FILE_LOGIN: Added pam_securetty.so$RESET"
                TELNET_ROOT_ALLOWED="no"
            fi
        fi
        
        ## /etc/securetty 파일은 기본으로 생성 되지 않는 파일이라 확인 후 있으면 수정 시작
        if [ ! -e "$FILE_SECURETTY" ]; then
            log "$BOLD[RESULT]$RESET $FILE_SECURETTY Removal of pts/* entries is unnecessary because the file does not exist."
        else
            ## 모든 pts/*를 제거
            backup "$FILE_SECURETTY"
            sed -i '/^[[:space:]]*pts\/[0-9]\+[[:space:]]*$/d' "$FILE_SECURETTY"
            log "$GREEN[RESULT] $FILE_SECURETTY: Removed pts/*$RESET"
        fi
    fi

    if [ "$SSH_ROOT_ALLOWED" = "yes" ]; then
        backup "$FILE_SSHD"
        ## PermitRootLogin no가 주석으로 존재하면 주석 해제
        if grep -Eq '^[[:space:]]*#?[[:space:]]*PermitRootLogin[[:space:]]+' "$FILE_SSHD"; then
            sed -i 's/^[[:space:]]*#\?[[:space:]]*PermitRootLogin[[:space:]]\+.*/PermitRootLogin no/' "$FILE_SSHD"
            log "$GREEN[RESULT] $FILE_SSHD: Uncommented PermitRootLogin no$RESET"
            SSH_ROOT_ALLOWED="no"
        else
            ## 없으면 새로 삽입
            echo "PermitRootLogin no" >> "$FILE_SSHD"
            log "$GREEN[RESULT] $FILE_SSHD: Added PermitRootLogin no$RESET"
            SSH_ROOT_ALLOWED="no"
        fi
    fi
else
    log "$BOLD[RESULT] Remote root login is already blocked.$RESET"
fi

## 둘 다 성공적으로 수정이 되면 PASS
if [ "$TELNET_ROOT_ALLOWED" = "no" ] && [ "$SSH_ROOT_ALLOWED" = "no" ]; then
    REMEDIATE_STATUS="PASS"
fi

cat > "$JSON" <<EOF
{
  "date": "$TS",
  "control_family": "AC-15",
  "check_target": "Restrict remote root login",
  "discussion": "Good: Remote terminal services are not used, or if used, direct root login is blocked.\nVulnerable: When remote terminal services are used, direct root login is permitted.",
  "check_content": "[Telnet]\n#cat /etc/pam.d/login\nauth required /lib/security/pam_securetty.so\n#cat /etc/securetty\nNo configuration entries for pts/0 ~ pts/x are present.\n[SSH]\n#cat /etc/ssh/sshd_config\nPermitRootLogin no",
  "fix_text": "[Telnet]\nStep 1) In /etc/securetty, remove or comment out the pts/0 ~ pts/x entries.\nStep 2) Edit or newly add the /etc/pam.d/login file.\n(Before) #auth required /lib/security/pam_securetty.so\n(After) auth required /lib/security/pam_securetty.so\n※ /etc/securetty: configuration file that restricts root access when connecting via Telnet.\nIf the /etc/securetty file contains any *pts/x entries, root remote login may be allowed regardless of the PAM module settings, so they must be removed.\nTTY (terminal-teletype): direct console login.\nPTS (pseudo-terminal): remote terminals such as Telnet/SSH.\n[SSH]\nStep 1) Open /etc/ssh/sshd_config with vi.\nStep 2) Configure as follows:\n(Before) #PermitRootLogin yes\n(After) PermitRootLogin no",
  "payload": {
    "severity": "high",
    "port": [22, 23],
    "service": ["telnet", "ssh"],
    "protocol": "TCP",
    "threat": ["Brute Force Attack", "Dictionary Attack", "Root account compromise and loss of access"],
    "TTP": ["T1110", "T1021.004", "T1133", "T1040", "T1078", "T1098"],
    "files_checked": ["$FILE_LOGIN", "$FILE_SECURETTY", "$FILE_SSHD"]
  },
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