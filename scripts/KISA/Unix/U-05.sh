#!/bin/bash

TS="$(date +%Y-%m-%dT%H:%M:%S%z)" 
DIR="$(cd "$(dirname "$0")" && pwd)"
LOGFILE="$DIR/KISA_LOG/U-05.log"     
JSON="$DIR/KISA_RESULT/U-05.json"    

mkdir -p "$(dirname "$LOGFILE")" "$(dirname "$JSON")"   

PROFILE_FILE="/etc/profile"
PROFILE_SRC="$DIR/profile"

CURRENT_PATH=""
PATH_STATUS="PASS"
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

RED=$'\e[1;31m'
GREEN=$'\e[1;32m'
BOLD=$'\e[1m'
RESET=$'\e[0m'

log() {
    printf "%s\n" "$*" | tee -a "$LOGFILE"
}

err() {
    printf "${RED}[ERROR] %s${RESET}\n" "$*" | tee -a "$LOGFILE" >&2
}

backup() {
    local src="$1"
    if [ -f "$src" ]; then
        local ts
        ts=$(date +%Y%m%d-%H%M%S)
        local name="$src.bak.${ts}"
        cp -p "$src" "$name"
        log "${BOLD}[BACKUP]${RESET} $src -> $name"
    else
        log "${BOLD}[BACKUP]${RESET} $src no backup"
    fi
}

log "${BOLD}============= [U-05] Linux Security Assessment =============${RESET}"
log "${BOLD}[INFO]${RESET} check target: current PATH environment variable of the root account"
log "${BOLD}[INFO]${RESET} check target files: ${FILES_CHECKED[*]}"

CURRENT_PATH="$PATH"

case "$CURRENT_PATH" in
    .*|:*)
    PATH_STATUS="FAIL"
    ;;
    *::*?*)
    PATH_STATUS="FAIL"
    ;;
esac

if [ "$PATH_STATUS" = "PASS" ]; then
    DETECT_STATUS="PASS"
fi

log "--------------------- Detect Result ---------------------"
log "${BOLD}[RESULT]${RESET} current PATH : $CURRENT_PATH"
log "${BOLD}[RESULT]${RESET} PATH complicance: $PATH_STATUS"
log "---------------------------------------------------------"
BF_CURRENT_PATH="$CURRENT_PATH"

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
        if [ -f "$PROFILE_FILE" ]; then
            backup "$PROFILE_FILE"
            install -m 0644 -o root -g root -- "$PROFILE_SRC" "$PROFILE_FILE"
            EFFECTIVE_PATH="$(env -i bash --noprofile --norc -lc '. /etc/profile; printf %s "$PATH"')"
            export PATH="$EFFECTIVE_PATH"
            log "$GREEN[RESULT] /etc/profile shifted$RESET"
            CURRENT_PATH="$PATH"
            REMEDIATE_STATUS="PASS"
        fi
    fi
else
    log "${BOLD}[INFO]${RESET} PATH is properly configured"
    REMEDIATE_STATUS="PASS"
fi
log "==============================================================="

cat > "$JSON" <<EOF
{
  "date": "$TS",  
  "control_family": "U-05",
  "check_target": "Root account PATH environment variable check",
  "discussion": "Compliant: The PATH environment variable does not include the dot . at the beginning or in the middle.\nVulnerable: The PATH environment variable does include the dot . at the beginning or in the middle.",
  "check_content": "#echo \$PATH\n /usr/local/sbin:/sbin:/usr/sbin:/bin:/usr/bin/X11:\n /usr/local/bin:/usr/bin:/usr/X11R6/bin:/root/bin\n Check whether the PATH variable output above contains a dot '.' or an empty segment '::'.",
  "fix_text": "(Legacy method) Modify the PATH environment variable definitions in configuration files such as /root/.bash_profile, /root/.profile, and /etc/profile.\n If the PATH definition includes . or :: (an empty segment) at the beginning or in the middle, remove them or move them to the end.\n (CentOS 7) Identify and modify the parts of /etc/profile where . or :: could be introduced. (e.g., the pathmunge function and its call sites)",
  "payload": {
    "severity": "high",
    "port": [],
    "service": ["PATH"],
    "protocol": "",
    "threat": ["Search-path hijacking", "Service/boot persistence by PATH interception", "Command execution as delivery vector"],
    "TTP": ["T1574.007", "T1574.008", "T1574.009", "T1059"],
    "files_checked": ["$PROFILE_FILE"],
    "results": [
      {
        "phase": "detect",
        "status": "$DETECT_STATUS",
        "current_path": "$BF_CURRENT_PATH"
      },
      {
        "phase": "remediate",
        "status": "$REMEDIATE_STATUS",
        "current_path": "$CURRENT_PATH"
      }
    ]
  }
}
EOF

exec -l $SHELL