#!/bin/bash
TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-60.log"
JSON_FILE="$DIR/results/U-60.json"
BACKUP_DIR="$DIR/backup/U-60"
BACKUP_FILE=""
BACKUP_MADE="no"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"

SYSTEMCTL_BIN="systemctl"
SYSTEMD_RUNTIME_DIR="/run/systemd/system"

UNIT_NOT_FOUND="N/A"
ACTIVE_UNKNOWN="unknown"
ACTIVE_YES="yes"
ACTIVE_NO="no"
REMOTE=""

SSH_UNITS=( "ssh.socket" "ssh.service" "sshd.service" )
TELNET_UNITS=( "telnet.socket" "xinetd.service" "inetd.service" "openbsd-inetd.service" )
RSERVICES_UNITS=( "xinetd.service" "inetd.service" "openbsd-inetd.service" )
FTP_UNITS=( "vsftpd.service" "proftpd.service" "pure-ftpd.service" )

# Output variables (set by detect functions)
SSH_UNIT="$UNIT_NOT_FOUND";        SSH_ACTIVE="$ACTIVE_UNKNOWN"
TELNET_UNIT="$UNIT_NOT_FOUND";     TELNET_ACTIVE="$ACTIVE_UNKNOWN"
RSERVICES_UNIT="$UNIT_NOT_FOUND";  RSERVICES_ACTIVE="$ACTIVE_UNKNOWN"
FTP_UNIT="$UNIT_NOT_FOUND";        FTP_ACTIVE="$ACTIVE_UNKNOWN"

# 설치 여부 (activation 과 별개로 설치만 돼 있어도 취약 판정)
TELNET_INSTALLED="no"
RSERVICES_INSTALLED="no"
FTP_INSTALLED="no"

# 설치 여부 점검용 패키지 목록
TELNET_PKGS_DETECT=( "telnetd" "inetutils-telnetd" "telnet-server" "xinetd" "openbsd-inetd" "inetutils-inetd" )
RSERVICES_PKGS_DETECT=( "rsh-server" "rsh" "rsh-redone-server" "rexec" "rlogin" )
FTP_PKGS_DETECT=( "vsftpd" "proftpd" "proftpd-basic" "pure-ftpd" )

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")"
}

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }
log_info() { echo -e "\033[37m[INFO] $*\033[0m"; log_file "[INFO] $*"; }
log_ok() { echo -e "\033[32m\033[1m[OK] $*\033[0m"; log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_error() { echo -e "\033[31m\033[1m[ERROR] $*\033[0m"; log_file "[ERROR] $*"; }
log_backup() { echo -e "\033[37m[BACKUP] $*\033[0m"; log_file "[BACKUP] $*"; }
log_patched() { echo -e "\033[32m\033[1m[PATCHED] $*\033[0m"; log_file "[PATCHED] $*"; }

backup_u60_configs() {
    local ts
    ts="$(date '+%Y%m%d_%H%M%S')"
    mkdir -p "$BACKUP_DIR"
    BACKUP_FILE="$BACKUP_DIR/U-60-config-${ts}.tar.gz"

    local targets=(
        /etc/ssh/sshd_config
        /etc/ssh/sshd_config.d
        /etc/ssh/ssh_host_*key*
        /etc/default/ssh

        /etc/xinetd.conf
        /etc/xinetd.d
        /etc/inetd.conf
        /etc/default/inetd

        /etc/vsftpd.conf
        /etc/vsftpd
        /etc/proftpd
        /etc/pure-ftpd

        /etc/systemd/system/ssh*.d
        /etc/systemd/system/sshd*.d
        /etc/systemd/system/xinetd*.d
        /etc/systemd/system/inetd*.d
        /etc/systemd/system/vsftpd*.d
        /etc/systemd/system/proftpd*.d
        /etc/systemd/system/pure-ftpd*.d

        /root/.ssh/authorized_keys
        /home/*/.ssh/authorized_keys
    )

    tar -czf "$BACKUP_FILE" --ignore-failed-read --absolute-names "${targets[@]}" 2>/dev/null
    log_backup "backup bundle -> $(basename "$BACKUP_FILE")"
    BACKUP_MADE="yes"
}

is_systemd_env() {
    command -v "$SYSTEMCTL_BIN" >/dev/null 2>&1 && [ -d "$SYSTEMD_RUNTIME_DIR" ]
}

unit_exists() {
    "$SYSTEMCTL_BIN" list-unit-files --no-legend 2>/dev/null | awk '{print $1}' | grep -qx "$1"
}

unit_active_yesno() {
    "$SYSTEMCTL_BIN" is-active --quiet "$1" && echo "$ACTIVE_YES" || echo "$ACTIVE_NO"
}

pick_active_unit() {
    local u
    for u in "$@"; do
        unit_exists "$u" || continue
        "$SYSTEMCTL_BIN" is-active --quiet "$u" && { echo "$u"; return 0; }
    done
    echo "$UNIT_NOT_FOUND"
    return 1
}

pick_unit() {
    local u
    for u in "$@"; do
        unit_exists "$u" && { echo "$u"; return 0; }
    done
    echo "$UNIT_NOT_FOUND"
    return 1
}

has_cmd() { command -v "$1" >/dev/null 2>&1; }

detect_pkg_mgr() {
    if has_cmd apt-get; then echo "apt"
    elif has_cmd dnf; then echo "dnf"
    elif has_cmd yum; then echo "yum"
    else echo "unknown"
    fi
}

pkg_is_installed() {
    if has_cmd dpkg-query; then
        dpkg-query -W -f='${db:Status-Status}\n' "$1" 2>/dev/null | grep -qx "installed"
    elif has_cmd rpm; then
        rpm -q "$1" >/dev/null 2>&1
    else
        return 1
    fi
}

# 패키지 목록 중 하나라도 설치돼 있으면 0(true) 반환
pkg_group_installed() {
    local p
    for p in "$@"; do
        pkg_is_installed "$p" && return 0
    done
    return 1
}

pkg_remove_one() {
    local mgr="$1" pkg="$2"
    if ! pkg_is_installed "$pkg"; then
        log_info "pkg not installed: $pkg"
        return 0
    fi

    case "$mgr" in
        apt) DEBIAN_FRONTEND=noninteractive apt-get -y purge "$pkg" >/dev/null 2>&1 ;;
        dnf) dnf -y remove "$pkg" >/dev/null 2>&1 ;;
        yum) yum -y remove "$pkg" >/dev/null 2>&1 ;;
        *) return 1 ;;
    esac

    if ! pkg_is_installed "$pkg"; then
        log_patched "removed package: $pkg"
        return 0
    else
        log_error "failed to remove package: $pkg"
        return 1
    fi
}

pkg_install_one() {
    local mgr="$1" pkg="$2"
    if pkg_is_installed "$pkg"; then
        log_info "pkg already installed: $pkg"
        return 0
    fi

    log_patched "install package: $pkg"
    case "$mgr" in
        apt)
            DEBIAN_FRONTEND=noninteractive apt-get -y update >/dev/null 2>&1
            DEBIAN_FRONTEND=noninteractive apt-get -y install "$pkg" >/dev/null 2>&1
            ;;
        dnf)
            dnf -y install "$pkg" >/dev/null 2>&1
            ;;
        yum)
            yum -y install "$pkg" >/dev/null 2>&1
            ;;
        *)
            return 1
            ;;
    esac
}

unit_present() {
    local state
    state="$("$SYSTEMCTL_BIN" show -p LoadState --value "$1" 2>/dev/null)"
    [ -n "$state" ] && [ "$state" != "not-found" ]
}

systemctl_apply_if_present() {
    local action="$1"; shift
    local u
    for u in "$@"; do
        if unit_present "$u"; then
            if "$SYSTEMCTL_BIN" "$action" "$u" >/dev/null 2>&1; then
                log_patched "systemctl $action $u"
            else
                log_error "systemctl $action $u failed"
            fi
        else
            log_info "unit not present: $u"
        fi
    done
}

ensure_ssh_active() {
    local unit="$UNIT_NOT_FOUND"

    if ! is_systemd_env; then
        log_error "systemd environment not detected. cannot enable/start ssh."
        return 1
    fi

    if unit_exists "ssh.service"; then unit="ssh.service"
    elif unit_exists "sshd.service"; then unit="sshd.service"
    elif unit_exists "ssh.socket"; then unit="ssh.socket"
    fi

    if [ "$unit" = "$UNIT_NOT_FOUND" ]; then
        log_error "No ssh unit files found after install."
        return 1
    fi

    "$SYSTEMCTL_BIN" daemon-reload >/dev/null 2>&1 || true

    if "$SYSTEMCTL_BIN" enable "$unit" >/dev/null 2>&1 && \
       "$SYSTEMCTL_BIN" start  "$unit" >/dev/null 2>&1; then

        if "$SYSTEMCTL_BIN" is-active --quiet "$unit"; then
            log_patched "ssh enabled/started: $unit"
            return 0
        else
            log_error "ssh start attempted but not active: $unit"
            return 1
        fi
    else
        log_error "failed to enable/start: $unit"
        return 1
    fi
}

detect_ssh() {
    SSH_UNIT="$UNIT_NOT_FOUND"
    SSH_ACTIVE="$ACTIVE_UNKNOWN"

    if is_systemd_env; then
        SSH_UNIT="$(pick_active_unit "${SSH_UNITS[@]}")"
        if [ "$SSH_UNIT" != "$UNIT_NOT_FOUND" ]; then
            SSH_ACTIVE="$ACTIVE_YES"
        else
            SSH_UNIT="$(pick_unit "${SSH_UNITS[@]}")"
            SSH_ACTIVE="$ACTIVE_NO"
        fi
    fi

    log_info "service=ssh unit=$SSH_UNIT active=$SSH_ACTIVE"
}

detect_telnet() {
    TELNET_UNIT="$UNIT_NOT_FOUND"
    TELNET_ACTIVE="$ACTIVE_UNKNOWN"

    if is_systemd_env; then
        TELNET_UNIT="$(pick_unit "${TELNET_UNITS[@]}")"
        if [ "$TELNET_UNIT" != "$UNIT_NOT_FOUND" ]; then
            TELNET_ACTIVE="$(unit_active_yesno "$TELNET_UNIT")"
        else
            TELNET_ACTIVE="$ACTIVE_NO"
        fi
    fi

    log_info "service=telnet unit=$TELNET_UNIT active=$TELNET_ACTIVE"
}

detect_rservices() {
    RSERVICES_UNIT="$UNIT_NOT_FOUND"
    RSERVICES_ACTIVE="$ACTIVE_UNKNOWN"

    if is_systemd_env; then
        RSERVICES_UNIT="$(pick_unit "${RSERVICES_UNITS[@]}")"
        if [ "$RSERVICES_UNIT" != "$UNIT_NOT_FOUND" ]; then
            RSERVICES_ACTIVE="$(unit_active_yesno "$RSERVICES_UNIT")"
        else
            RSERVICES_ACTIVE="$ACTIVE_NO"
        fi
    fi

    log_info "service=rservices unit=$RSERVICES_UNIT active=$RSERVICES_ACTIVE"
}

detect_ftp() {
    FTP_UNIT="$UNIT_NOT_FOUND"
    FTP_ACTIVE="$ACTIVE_UNKNOWN"

    if is_systemd_env; then
        FTP_UNIT="$(pick_unit "${FTP_UNITS[@]}")"
        if [ "$FTP_UNIT" != "$UNIT_NOT_FOUND" ]; then
            FTP_ACTIVE="$(unit_active_yesno "$FTP_UNIT")"
        else
            FTP_ACTIVE="$ACTIVE_NO"
        fi
    fi

    log_info "service=ftp unit=$FTP_UNIT active=$FTP_ACTIVE"
}

detect() {
    log "============================================================="
    log "\t\t[U-60] Allow ssh remote access"
    log "============================================================="
    log_info $TS
    log_info "assessment file(ssh): ${SSH_UNITS[*]}"
    log_info "assessment file(telnet): ${TELNET_UNITS[*]}"
    log_info "assessment file(rservices): ${RSERVICES_UNITS[*]}"
    log_info "assessment file(ftp): ${FTP_UNITS[*]}"

    REMOTE="$ACTIVE_NO"
    detect_ssh
    detect_telnet
    detect_rservices
    detect_ftp

    SSH_ON=0
    OTHERS_ON=0

    [ "$SSH_ACTIVE" = "$ACTIVE_YES" ] && SSH_ON=1

    # 설치 여부 기준으로 취약 판정 (KISA: ssh, telnet이 동시에 설치되어 있는 경우 취약)
    pkg_group_installed "${TELNET_PKGS_DETECT[@]}"    && TELNET_INSTALLED="yes"
    pkg_group_installed "${RSERVICES_PKGS_DETECT[@]}" && RSERVICES_INSTALLED="yes"
    pkg_group_installed "${FTP_PKGS_DETECT[@]}"       && FTP_INSTALLED="yes"

    if [ "$TELNET_INSTALLED" = "yes" ] || [ "$RSERVICES_INSTALLED" = "yes" ] || [ "$FTP_INSTALLED" = "yes" ]; then
        OTHERS_ON=1
    fi

    if [ $SSH_ON -eq 1 ] || [ $OTHERS_ON -eq 1 ]; then
        REMOTE="$ACTIVE_YES"
    fi

    if [ "$REMOTE" = "$ACTIVE_YES" ]; then
        if [ $SSH_ON -eq 1 ] && [ $OTHERS_ON -eq 0 ]; then
            DETECT_STATUS="PASS"
        else
            DETECT_STATUS="FAIL"
        fi
    else
        DETECT_STATUS="PASS"
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        if [ $SSH_ON -eq 1 ] && [ $OTHERS_ON -eq 1 ]; then
            log_detected "Detect status: $DETECT_STATUS"
            log_detected "Reason: SSH is active but insecure remote services are also installed (Telnet/r-services/FTP must be removed)."
        elif [ $SSH_ON -eq 0 ] && [ $OTHERS_ON -eq 1 ]; then
            log_detected "Detect status: $DETECT_STATUS"
            log_detected "Reason: Insecure remote services are installed and SSH is not active."
        else
            log_detected "Detect status: $DETECT_STATUS"
            log_detected "Reason: Policy violation detected."
        fi
        log_detected "Remote service use: $REMOTE"
        log_detected "SSH active: $SSH_ACTIVE"
        log_detected "Telnet installed: $TELNET_INSTALLED (active: $TELNET_ACTIVE)"
        log_detected "Rservices installed: $RSERVICES_INSTALLED (active: $RSERVICES_ACTIVE)"
        log_detected "FTP installed: $FTP_INSTALLED (active: $FTP_ACTIVE)"
    else
        if [ "$REMOTE" = "$ACTIVE_NO" ]; then
            log_ok "Detect status: $DETECT_STATUS"
            log_ok "Remote service use: $REMOTE (no remote service active or installed)"
        else
            log_ok "Detect status: $DETECT_STATUS"
            log_ok "Remote service use: $REMOTE (only SSH is active, no insecure services installed)"
            log_ok "SSH active: $SSH_ACTIVE"
            log_ok "Telnet installed: $TELNET_INSTALLED (active: $TELNET_ACTIVE)"
            log_ok "Rservices installed: $RSERVICES_INSTALLED (active: $RSERVICES_ACTIVE)"
            log_ok "FTP installed: $FTP_INSTALLED (active: $FTP_ACTIVE)"
        fi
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
        log "\n===================== Remediate Result ======================"
        log_info "Remediate Status: $REMEDIATE_STATUS"
        log_info "SSH active: $SSH_ACTIVE"
        log_info "Telnet installed: $TELNET_INSTALLED (active: $TELNET_ACTIVE)"
        log_info "Rservices installed: $RSERVICES_INSTALLED (active: $RSERVICES_ACTIVE)"
        log_info "FTP installed: $FTP_INSTALLED (active: $FTP_ACTIVE)"
        log "=============================================================\n"
        return
    fi

    backup_u60_configs

    local mgr
    mgr="$(detect_pkg_mgr)"
    if [ "$mgr" = "unknown" ]; then
        log_error "No supported package manager found (apt/dnf/yum)."
        return
    fi

    TELNET_PKGS=( "telnetd" "inetutils-telnetd" "telnet-server" )
    RSERVICES_PKGS=( "rsh-server" "rsh" "rsh-redone-server" "rexec" "rlogin" )
    FTP_PKGS=( "vsftpd" "proftpd" "proftpd-basic" "pure-ftpd" )
    INETD_PKGS=( "xinetd" "inetd" "openbsd-inetd" "inetutils-inetd" )

    if is_systemd_env; then
        systemctl_apply_if_present stop \
            telnet.socket telnet.service \
            xinetd.service inetd.service openbsd-inetd.service \
            vsftpd.service proftpd.service pure-ftpd.service

        systemctl_apply_if_present disable \
            telnet.socket telnet.service \
            xinetd.service inetd.service openbsd-inetd.service \
            vsftpd.service proftpd.service pure-ftpd.service
    fi

    local p
    for p in "${TELNET_PKGS[@]}"; do pkg_remove_one "$mgr" "$p"; done
    for p in "${RSERVICES_PKGS[@]}"; do pkg_remove_one "$mgr" "$p"; done
    for p in "${FTP_PKGS[@]}"; do pkg_remove_one "$mgr" "$p"; done
    for p in "${INETD_PKGS[@]}"; do pkg_remove_one "$mgr" "$p"; done

    "$SYSTEMCTL_BIN" daemon-reload 2>/dev/null || true

    if [ "$SSH_ACTIVE" != "$ACTIVE_YES" ]; then
        pkg_install_one "$mgr" "openssh-server" || log_error "failed to install openssh-server"
        ensure_ssh_active || log_error "failed to enable/start ssh"
    else
        ensure_ssh_active || true
    fi

    detect_ssh
    detect_telnet
    detect_rservices
    detect_ftp

    local SSH_ON=0 OTHERS_ON=0
    REMOTE="$ACTIVE_NO"
    TELNET_INSTALLED="no"
    RSERVICES_INSTALLED="no"
    FTP_INSTALLED="no"

    [ "$SSH_ACTIVE" = "$ACTIVE_YES" ] && SSH_ON=1

    pkg_group_installed "${TELNET_PKGS_DETECT[@]}"    && TELNET_INSTALLED="yes"
    pkg_group_installed "${RSERVICES_PKGS_DETECT[@]}" && RSERVICES_INSTALLED="yes"
    pkg_group_installed "${FTP_PKGS_DETECT[@]}"       && FTP_INSTALLED="yes"

    if [ "$TELNET_INSTALLED" = "yes" ] || [ "$RSERVICES_INSTALLED" = "yes" ] || [ "$FTP_INSTALLED" = "yes" ]; then
        OTHERS_ON=1
    fi

    if [ $SSH_ON -eq 1 ] || [ $OTHERS_ON -eq 1 ]; then
        REMOTE="$ACTIVE_YES"
    fi

    if [ "$REMOTE" = "$ACTIVE_YES" ]; then
        if [ $SSH_ON -eq 1 ] && [ $OTHERS_ON -eq 0 ]; then
            REMEDIATE_STATUS="PASS"
        else
            REMEDIATE_STATUS="FAIL"
        fi
    else
        REMEDIATE_STATUS="PASS"
    fi

    log "\n===================== Remediate Result ======================"
    if [ "$REMEDIATE_STATUS" = "FAIL" ]; then
        log_detected "Remediate status: $REMEDIATE_STATUS"
        log_detected "Remote service use: $REMOTE"
        log_detected "SSH active: $SSH_ACTIVE"
        log_detected "Telnet installed: $TELNET_INSTALLED (active: $TELNET_ACTIVE)"
        log_detected "Rservices installed: $RSERVICES_INSTALLED (active: $RSERVICES_ACTIVE)"
        log_detected "FTP installed: $FTP_INSTALLED (active: $FTP_ACTIVE)"
    else
        log_ok "Remediate status: $REMEDIATE_STATUS"
        log_ok "Remote service use: $REMOTE"
        log_ok "SSH active: $SSH_ACTIVE"
        log_ok "Telnet installed: $TELNET_INSTALLED (active: $TELNET_ACTIVE)"
        log_ok "Rservices installed: $RSERVICES_INSTALLED (active: $RSERVICES_ACTIVE)"
        log_ok "FTP installed: $FTP_INSTALLED (active: $FTP_ACTIVE)"
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-6"],
    "check_target": "Allow ssh remote access",
    "discussion": "Good: When using the SSH protocol for remote access ※ If SSH and Telnet are installed simultaneously, the system is considered vulnerable. Vulnerable: When using unsecure protocols such as Telnet or FTP for remote access.",
    "check_content": "Stop using insecure services such as Telnet and FTP, and install and use SSH.",
    "fix_text": "Step 1) Run the SSH service activation command: #service start sshd or #service start ssh Step 2) If SSH installation is required, contact your OS vendor for instructions on how to install the SSH service and then install it on your server.",
    "payload": {
        "severity": "medium",
        "port": [20, 21, 22, 23, 512, 513, 514],
        "service": ["sshd", "telnetd", "xinetd", "inetd", "rshd", "rlogind", "rexecd", "vsftpd", "proftpd", "pure-ftpd"],
        "protocol": ["SSH", "Telnet", "rsh", "rlogin", "rexec", "FTP"],
        "threat": [],
        "TTP": [],
        "files_checked": ["ssh.socket", "ssh.service", "sshd.service", "telnet.socket", "xinetd.service", "inetd.service", "openbsd-inetd.service", "vsftpd.service", "proftpd.service", "pure-ftpd.service"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "remote_service_use": "$REMOTE",
            "ssh_active": "$SSH_ACTIVE",
            "telnet_installed": "$TELNET_INSTALLED",
            "telnet_active": "$TELNET_ACTIVE",
            "rservices_installed": "$RSERVICES_INSTALLED",
            "rservices_active": "$RSERVICES_ACTIVE",
            "ftp_installed": "$FTP_INSTALLED",
            "ftp_active": "$FTP_ACTIVE"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "remote_service_use": "$REMOTE",
            "ssh_active": "$SSH_ACTIVE",
            "telnet_installed": "$TELNET_INSTALLED",
            "telnet_active": "$TELNET_ACTIVE",
            "rservices_installed": "$RSERVICES_INSTALLED",
            "rservices_active": "$RSERVICES_ACTIVE",
            "ftp_installed": "$FTP_INSTALLED",
            "ftp_active": "$FTP_ACTIVE"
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
