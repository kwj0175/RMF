#!/bin/bash
# U-42: 최신 보안패치 및 벤더 권고사항 적용 — 탐지 전용

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_FILE="$DIR/logs/U-42.log"
JSON_FILE="$DIR/results/U-42.json"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="N/A"

DETECT_FAILURES=()

BF_SERVICE_RUNNING="false"
BF_SECURITY_SOURCE=""
BF_UNATTENDED_UPGRADE=0
BF_PENDING_UPDATES="[]"

DISTRO_ID=$(lsb_release -is 2>/dev/null || echo "Ubuntu")
DISTRO_CODENAME=$(lsb_release -cs 2>/dev/null || echo "unknown")
SECURITY_ORIGIN="${DISTRO_ID}:${DISTRO_CODENAME}-security"
UBUNTU_SECURITY_REPO="security.ubuntu.com"

# ==============================================================================

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")"
    if [ "$(id -u)" -ne 0 ]; then
        log_error "Root privileges are required."
        exit 1
    fi
}

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log()          { echo -e "$*"; log_file "$*"; }
log_info()     { echo -e "\033[37m[INFO] $*\033[0m";           log_file "[INFO] $*"; }
log_ok()       { echo -e "\033[32m\033[1m[OK] $*\033[0m";      log_file "[OK] $*"; }
log_detected() { echo -e "\033[33m\033[1m[DETECTED] $*\033[0m"; log_file "[DETECTED] $*"; }
log_error()    { echo -e "\033[31m\033[1m[ERROR] $*\033[0m";   log_file "[ERROR] $*"; }

# ==============================================================================
# 유틸리티
# ==============================================================================

array_to_json() {
    local arr=("$@")
    if [ ${#arr[@]} -eq 0 ]; then echo "[]"; return; fi
    local json="["
    for item in "${arr[@]}"; do
        item=$(echo "$item" | sed 's/\\/\\\\/g; s/"/\\"/g')
        json="${json}\"${item}\", "
    done
    json="${json%, }]"
    echo "$json"
}

parse_apt_config_array() {
    local config_key="$1"
    local result_array=()
    local single_value
    single_value=$(apt-config dump 2>/dev/null | grep "^${config_key} " | sed 's/.*"\(.*\)".*/\1/')
    [ -n "$single_value" ] && [ "$single_value" != '""' ] && result_array+=("$single_value")
    while IFS= read -r line; do
        local value
        value=$(echo "$line" | sed 's/.*"\(.*\)".*/\1/')
        [ -n "$value" ] && [ "$value" != '""' ] && result_array+=("$value")
    done < <(apt-config dump 2>/dev/null | grep "^${config_key}:: ")
    array_to_json "${result_array[@]}"
}

# ==============================================================================
# 점검 함수
# ==============================================================================

check_unattended_service() {
    if ! dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q "install ok installed"; then
        DETECT_FAILURES+=("Package 'unattended-upgrades' is not installed.")
        return 1
    fi
    if systemctl is-active --quiet unattended-upgrades.service; then
        BF_SERVICE_RUNNING="true"
        return 0
    else
        DETECT_FAILURES+=("Service 'unattended-upgrades' is not running.")
        return 1
    fi
}

check_security_source() {
    local security_found=false uri=""
    while IFS= read -r line; do
        if echo "$line" | grep -q "$UBUNTU_SECURITY_REPO"; then
            security_found=true
            uri=$(echo "$line" | awk '{print $2}')
            break
        fi
    done < <(apt-cache policy 2>/dev/null | grep -E "http.*security")

    if [ "$security_found" = true ]; then
        BF_SECURITY_SOURCE="$uri"
        return 0
    fi
    DETECT_FAILURES+=("Security repository not configured in APT sources.")
    return 1
}

check_auto_upgrade_config() {
    BF_UNATTENDED_UPGRADE=$(apt-config dump 2>/dev/null \
        | grep "APT::Periodic::Unattended-Upgrade" | grep -o '"[0-9]*"' | tr -d '"')
    BF_UNATTENDED_UPGRADE=${BF_UNATTENDED_UPGRADE:-0}

    local allowed_origins
    allowed_origins=$(parse_apt_config_array "Unattended-Upgrade::Allowed-Origins")
    local has_security=false
    while IFS= read -r origin; do
        origin=$(echo "$origin" | sed 's/^[[:space:]]*"//; s/"[[:space:]]*,*$//')
        [ "$origin" = "$SECURITY_ORIGIN" ] && has_security=true && break
        echo "$origin" | grep -qE '\$\{distro_id\}:\$\{distro_codename\}-security' \
            && has_security=true && break
    done < <(echo "$allowed_origins" | grep -o '"[^"]*"')

    if [ "$BF_UNATTENDED_UPGRADE" -eq 0 ]; then
        DETECT_FAILURES+=("APT::Periodic::Unattended-Upgrade is disabled (value=0).")
    fi
    if [ "$has_security" = false ]; then
        DETECT_FAILURES+=("Security origin not in Unattended-Upgrade::Allowed-Origins.")
    fi
}

check_pending_security_updates() {
    log_info "Updating APT package lists..."
    if ! apt-get update -qq 2>/dev/null; then
        DETECT_FAILURES+=("Failed to update APT package lists (network/repo issue).")
        return 1
    fi

    local pending_list=()
    while IFS= read -r line; do
        echo "$line" | grep -qE "\s${DISTRO_CODENAME}-security\s" || continue
        pending_list+=("$(echo "$line" | awk '{print $2}')")
    done < <(apt-get -s dist-upgrade 2>/dev/null | grep "^Inst")

    BF_PENDING_UPDATES=$(array_to_json "${pending_list[@]}")

    if [ ${#pending_list[@]} -gt 0 ]; then
        DETECT_FAILURES+=("${#pending_list[@]} pending security update(s) found.")
        for pkg in "${pending_list[@]}"; do
            log_detected "Pending: $pkg"
        done
    fi
}

# ==============================================================================

detect() {
    log "============================================================="
    log "\t\t[U-42] Latest Security Patch Application"
    log "============================================================="
    log_info "Time: $TS"
    log_info "Files: /etc/apt/sources.list, /etc/apt/apt.conf.d/50unattended-upgrades, /etc/apt/apt.conf.d/20auto-upgrades"

    check_unattended_service
    check_security_source
    check_auto_upgrade_config
    check_pending_security_updates

    log "\n======================= Detect Result ======================="
    if [ ${#DETECT_FAILURES[@]} -eq 0 ]; then
        DETECT_STATUS="PASS"
        log_ok "Detect status: PASS"
        log_ok "unattended-upgrades is active and no pending security updates."
    else
        DETECT_STATUS="FAIL"
        log_detected "Detect status: FAIL"
        for msg in "${DETECT_FAILURES[@]}"; do
            log_detected "$msg"
        done
        log_info "Manual action required:"
        log_info "  1) apt-get install unattended-upgrades"
        log_info "  2) systemctl enable --now unattended-upgrades"
        log_info "  3) apt-get upgrade (apply pending security updates)"
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["CM-7", "SI-2"],
    "check_target": "Latest security patch application for all installed packages",
    "discussion": "Good: unattended-upgrades is active, security repo configured, no pending security updates.\\nVulnerable: Security patches are not regularly applied or pending updates exist.",
    "check_content": "apt-get -s dist-upgrade | grep '${DISTRO_CODENAME}-security'\\nsystemctl is-active unattended-upgrades\\napt-config dump | grep Unattended-Upgrade",
    "fix_text": "1) apt-get install unattended-upgrades && systemctl enable --now unattended-upgrades\\n2) Configure Allowed-Origins in /etc/apt/apt.conf.d/50unattended-upgrades\\n3) apt-get upgrade to apply pending security updates",
    "payload": {
        "severity": "high",
        "port": [],
        "service": ["apt", "unattended-upgrades"],
        "protocol": [],
        "threat": ["Exploitation of known unpatched vulnerabilities"],
        "TTP": ["T1190", "T1068"],
        "files_checked": [
            "/etc/apt/sources.list",
            "/etc/apt/apt.conf.d/50unattended-upgrades",
            "/etc/apt/apt.conf.d/20auto-upgrades"
        ]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "service_running": $BF_SERVICE_RUNNING,
            "security_source": "$BF_SECURITY_SOURCE",
            "unattended_upgrade_enabled": $BF_UNATTENDED_UPGRADE,
            "pending_security_updates": $BF_PENDING_UPDATES
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "service_running": $BF_SERVICE_RUNNING,
            "security_source": "$BF_SECURITY_SOURCE",
            "unattended_upgrade_enabled": $BF_UNATTENDED_UPGRADE,
            "pending_security_updates": $BF_PENDING_UPDATES
        }
    ]
}
EOF
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
}

main() {
    init_path
    detect
    write_json
}

main
