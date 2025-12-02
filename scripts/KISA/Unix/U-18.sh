#!/bin/bash

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"         
DIR="$(cd "$(dirname "$0")" && pwd)"        
LOGFILE="$DIR/KISA_LOG/U-18.log"            
JSON="$DIR/KISA_RESULT/U-18.json"           

mkdir -p "$(dirname "$LOGFILE")" "$(dirname "$JSON")"

FILE_DENY="/etc/hosts.deny"
FILE_ALLOW="/etc/hosts.allow"

PORT_SSH=22

IPTABLES_ACTIVE="no"
TCPWRAPPER_ACTIVE="no"
IPTABLES_SETTING="no"
TCPWRAPPER_SETTING="no"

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

log "$BOLD============= [U-18] Linux Security Assessment =============$RESET"
log "$BOLD[INFO]$RESET Check whether iptables is installed"

if command -v iptables >/dev/null 2>&1; then
    IPTABLES_ACTIVE="yes"
else
    log "$BOLD[INFO]$RESET iptables not exist"
fi

if [ "$IPTABLES_ACTIVE" = "yes" ]; then
    POLICY_DROP=0
    if iptables -S | grep -Eq '^-P INPUT (DROP|REJECT)'; then
        POLICY_DROP=1
    fi

    ALLOW_ON_PORT=$(iptables -S | awk -v p="$PORT_SSH" '
    /--dport/ && $0 ~ ("--dport "p) && $0 ~ /-j ACCEPT/ && $0 ~ /-s / {print; c++}
    END{print (c>0)?"YES":"NO"}' | tail -1)

    DENY_ON_PORT=$(iptables -S | awk -v p="$PORT_SSH" '
    /--dport/ && $0 ~ ("--dport "p) && $0 ~ /-j (DROP|REJECT)/ {print; d++}
    END{print (d>0)?"YES":"NO"}' | tail -1)

    if [ "$ALLOW_ON_PORT" = "YES" ] && { [ "$POLICY_DROP" = "1" ] || [ "$DENY_ON_PORT" = "YES" ]; }; then
        IPTABLES_SETTING="yes"
    fi
fi

log "$BOLD[INFO]$RESET TCP Wrapper assessment files: $FILE_ALLOW && $FILE_DENY"
if [ -s "$FILE_ALLOW" ] || [ -s "$FILE_DENY" ]; then
    TCPWRAPPER_ACTIVE="yes"
else
    log "$BOLD[INFO]$RESET TCP_wrapper not exist"
fi

if [ "$TCPWRAPPER_ACTIVE" = "yes" ]; then
    DENY_ALL=$(grep -Eq '^[[:space:]]*ALL[[:space:]]*:[[:space:]]*ALL([[:space:]]|$)' "$FILE_DENY" \
            && echo yes || echo no)
    ALLOW_SSH=$(grep -Eq '^[[:space:]]*sshd[[:space:]]*:' "$FILE_ALLOW" \
            && echo yes || echo no)
    if [ "$DENY_ALL" = "yes" ] && [ "$ALLOW_SSH" = "yes" ]; then
        TCPWRAPPER_SETTING="yes"
    fi
fi

if [ "$IPTABLES_SETTING" = "yes" ] && [ "$TCPWRAPPER_SETTING" = "yes" ]; then
    DETECT_STATUS="PASS"
    REMEDIATE_STATUS="PASS"
fi

log "------------- Detect Result -------------"
log "$BOLD[RESULT]$RESET iptables uses: $IPTABLES_ACTIVE"
log "$BOLD[RESULT]$RESET iptables IP/port access restrictions enable: $IPTABLES_SETTING"
log "$BOLD[RESULT]$RESET TCP Wrapper uses: $TCPWRAPPER_ACTIVE"
log "$BOLD[RESULT]$RESET TCP Wrapper IP/port access restrictions enable: $TCPWRAPPER_SETTING"
log "------------------------------------"

BF_IPTABLES_SETTING=$IPTABLES_SETTING

if [ "$DETECT_STATUS" = "FAIL" ] && [ "$IPTABLES_SETTING" = "no" ]; then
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
        backup "/etc/sysconfig/iptables"

        read -rp "Enter CIDR on port ${PORT_SSH} (comma or space separated): " CIDRS_RAW
        CIDRS_RAW="${CIDRS_RAW//,/ }"
        CIDRS_RAW="${CIDRS_RAW//  / }"

        for c in $CIDRS_RAW; do
            [ -z "$c" ] && continue
            log "$GREEN[RESULT] Accept from $c -> tcp dport ${PORT_SSH} $RESET"
            iptables -A INPUT -p tcp -s "$c" --dport "$PORT_SSH" -j ACCEPT
        done

        log "$GREEN[RESULT] Reject others -> tcp dport ${PORT_SSH} $RESET"
        iptables -A INPUT -p tcp --dport "$PORT_SSH" -j REJECT --reject-with tcp-reset

        if iptables-save > /etc/sysconfig/iptables; then
            IPTABLES_SETTING="yes"
            REMEDIATE_STATUS="PASS"
        else
            REMEDIATE_STATUS="FAIL"
        fi
    fi
else
    log "$BOLD[RESULT] IP/PORT access restriction already set$RESET"
fi

cat > "$JSON" <<EOF
{
  "date": "$TS",
  "control_family": "AC-6, SI-7",
  "check_target": "IP/PORT access restriction",
  "discussion": "Good: IP address and port restrictions are configured for specific hosts allowed to connect.\nVulnerable: IP address and port restrictions are not configured for specific hosts allowed to connect.",
  "check_content": "[TCP Wrapper] Verify that 'deny all' (ALL:ALL) is applied and that the allowlisted source IPs are appropriate.\n# cat /etc/hosts.deny\n# cat /etc/hosts.allow\n\n [iptables] Check the rule set to ensure only approved source IPs and service ports are allowed; all others are dropped/rejected.\n# iptables -L",
  "fix_text": "[iptables] Step 1) Add IP/port access policy with iptables (e.g., restrict SSH): # iptables -A INPUT -p tcp -s 192.168.1.0/24 --dport 22 -j ACCEPT; # iptables -A INPUT -p tcp --dport 22 -j DROP\nStep 2) Save iptables configuration: # /etc/rc.d/init.d/iptables save [TCP Wrapper] Step 1) Open '/etc/hosts.deny' with vi (create if missing)\nStep 2) Edit or insert (ALL deny): (Before) no setting (After) ALL:ALL\nStep 3) Open '/etc/hosts.allow' with vi (create if missing)\n(Before) no setting (After) sshd : 192.168.0.148, 192.168.0.6\n(Configure other services in the same way)\n<TCP Wrapper services supported>\nSYSTAT, FINGER, FTP, TELNET, RLOGIN, RSH, TALK, EXEC, TFTP, SSH\n<Access control is governed by the following two files>\n/etc/hosts.deny --> configure IPs denied access to the system\n/etc/hosts.allow --> configure IPs allowed access to the system\nIf both files are missing --> all access is allowed",
  "payload": {
    "severity": "high",
    "port": [22],
    "service": ["ssh", "iptables", "TCP Wrapper"],
    "protocol": "",
    "threat": ["Brute force attcks", "Clear-text credential exposure", "Remote service exploitation", "Information disclosure", "UDP reflection", "Lateral movement"],
    "TTP": ["T1110", "T1210", "T1190", "T1595", "T1498.002", "T1021"],
    "files_checked": ["$FILE_DENY", "$FILE_ALLOW"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "iptables uses": "$IPTABLES_ACTIVE",
      "iptables IP/port access restrictions enable": "$BF_IPTABLES_SETTING",
      "TCP Wrapper uses": "$TCPWRAPPER_ACTIVE",
      "TCP Wrapper IP/port access restrictions enable": "$TCPWRAPPER_SETTING"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "iptables uses": "$IPTABLES_ACTIVE",
      "iptables IP/port access restrictions enable": "$IPTABLES_SETTING",
      "TCP Wrapper uses": "$TCPWRAPPER_ACTIVE",
      "TCP Wrapper IP/port access restrictions enable": "$TCPWRAPPER_SETTING"
    }
  ]
}
EOF