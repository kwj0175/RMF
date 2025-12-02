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
    local ts
    ts=$(date '+%Y%m%d-%H%M%S')
    local name="${src}.bak.${ts}"

    if [ -f "$src" ]; then
        cp -p "$src" "$name"
        log "$BOLD[BACKUP]$RESET $src -> $name"
    else
        log "$BOLD[BACKUP]$RESET $src no backup"        
    fi
}

log "$BOLD============= [U-01] Linux Security Assessment =============$RESET"
log "$BOLD[INFO]$RESET telnet assessment files: $FILE_LOGIN && $FILE_SECURETTY"

if ss -ltnp 2>/dev/null | awk '$1=="LISTEN" && $4 ~ /:23$/ {found=1} END {exit !found}'; then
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

log "$BOLD[INFO]$RESET SSH assessment files: $FILE_SSHD"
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

log "------------- Detect Result -------------"
log "$BOLD[RESULT]$RESET Telnet activation: $TELNET_ACTIVE"
log "$BOLD[RESULT]$RESET Telnet remote root login enabled: $TELNET_ROOT_ALLOWED"
log "$BOLD[RESULT]$RESET SSH activation: $SSH_ACTIVE"
log "$BOLD[RESULT]$RESET SSH remote root login enabled: $SSH_ROOT_ALLOWED"
log "------------------------------------"

BF_TELNET_ROOT_ALLOWED=$TELNET_ROOT_ALLOWED
BF_SSH_ROOT_ALLOWED=$SSH_ROOT_ALLOWED

if [ "$DETECT_STATUS" = "FAIL" ]; then
    DO_REMEDIATE="no"
    read -rp "Do you want remediate? (Y/n): " answer
    case "$answer" in
        [Yy]|"")
            DO_REMEDIATE="yes"
            ;;
        [Nn])
            ;;
    esac
    if [ "$DO_REMEDIATE" = "yes" ]; then
        
        if [ "$TELNET_ROOT_ALLOWED" = "yes" ]; then
            if grep -Eq '^[[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so([[:space:]]|$)' "$FILE_LOGIN"; then
                log "$BOLD[RESULT]$RESET Already set pam_securetty.so "
                TELNET_ROOT_ALLOWED="no"
            else
                backup "$FILE_LOGIN"
                if grep -Eq '^[[:space:]]*#.*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so' "$FILE_LOGIN"; then
                    sed -Ei 's/^[[:space:]]*#([[:space:]]*auth[[:space:]]+(required|requisite)[[:space:]]+.*pam_securetty\.so.*)/\1/' "$FILE_LOGIN"
                    log "$GREEN[RESULT] $FILE_LOGIN: Uncommented pam_securetty.so$RESET"
                    TELNET_ROOT_ALLOWED="no"
                else
                    echo 'auth required pam_securetty.so' >> "$FILE_LOGIN"
                    log "$GREEN[RESULT] $FILE_LOGIN: Added pam_securetty.so$RESET"
                    TELNET_ROOT_ALLOWED="no"
                fi
            fi
            
            if [ ! -e "$FILE_SECURETTY" ]; then
                log "$BOLD[RESULT]$RESET $FILE_SECURETTY Removal of pts/* entries is unnecessary because the file does not exist."
            else
                backup "$FILE_SECURETTY"
                sed -i '/^[[:space:]]*pts\/[0-9]\+[[:space:]]*$/d' "$FILE_SECURETTY"
                log "$GREEN[RESULT] $FILE_SECURETTY: Removed pts/*$RESET"
            fi
        fi

        if [ "$SSH_ROOT_ALLOWED" = "yes" ]; then
            backup "$FILE_SSHD"
            if grep -Eq '^[[:space:]]*#?[[:space:]]*PermitRootLogin[[:space:]]+' "$FILE_SSHD"; then
                sed -i 's/^[[:space:]]*#\?[[:space:]]*PermitRootLogin[[:space:]]\+.*/PermitRootLogin no/' "$FILE_SSHD"
                log "$GREEN[RESULT] $FILE_SSHD: Uncommented PermitRootLogin no$RESET"
                SSH_ROOT_ALLOWED="no"
            else
                echo "PermitRootLogin no" >> "$FILE_SSHD"
                log "$GREEN[RESULT] $FILE_SSHD: Added PermitRootLogin no$RESET"
                SSH_ROOT_ALLOWED="no"
            fi
        fi
    fi
else
    log "$BOLD[RESULT] Remote root login is already blocked.$RESET"
fi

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