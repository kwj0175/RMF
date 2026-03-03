#!/bin/bash

# ==============================================================================
# [Safety Check] 루트 권한 확인
# ==============================================================================
check_root_privilege(){
    if [ "${EUID:-$(id -u)}" -ne 0 ]; then
        echo "Error: This script must be run as root." >&2
        exit 1
    fi
}
check_root_privilege
# ==============================================================================

# ==============================================================================
# KISA Security Check Script - U-42
# Apply the latest security patches and vendor recommendations
# ==============================================================================
AUDIT_CODE="U-42"
SESSION_TIME=$(date "+%Y%m%d_%H%M%S")
AUDIT_DESCRIPTION="Apply the latest security patches and vendor recommendations"
DIR="$(cd "$(dirname "$0")" && pwd)"

# ==============================================================================
# [ Logging Package ]
# ==============================================================================
LOG_FILE="${DIR}/logs/U-42.log"
[ ! -d "$(dirname "$LOG_FILE")" ] && mkdir -p "$(dirname "$LOG_FILE")"

# ANSI Color Codes
WHITE='\033[37m'
GREEN='\033[32m'
YELLOW='\033[33m'
RED='\033[31m'
BOLD='\033[1m'
NC='\033[0m' # No Color

# Formatting Constants
TERM_WIDTH=70

# File Logging Helper (Strip ANSI codes)
log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

# Standard Output & Logging
log() { echo -e "$*"; log_file "$*"; }

# Level Specific Logs
log_info() { echo -e "${WHITE}[INFO] $1${NC}"; log_file "[INFO] $1"; }
log_ok() { echo -e "${GREEN}${BOLD}[OK] $1${NC}"; log_file "[OK] $1"; }
log_detected() { echo -e "${YELLOW}${BOLD}[DETECTED] $1${NC}"; log_file "[DETECTED] $1"; }
log_error() { echo -e "${RED}${BOLD}[ERROR] $1${NC}"; log_file "[ERROR] $1"; }
log_backup() { echo -e "${WHITE}[BACKUP] $1${NC}"; log_file "[BACKUP] $1"; }
log_patched() { echo -e "${GREEN}${BOLD}[PATCHED] $1${NC}"; log_file "[PATCHED] $1"; }

# Line Printer with Text Centering
print_line_with_text() {
    local text="$1"
    local line_char="="
    
    if [ -z "$text" ]; then
        # 텍스트가 없는 경우: 전체를 구분선으로 채움
        local full_line=""
        printf -v full_line '%*s' "$TERM_WIDTH"
        echo "${full_line// /$line_char}"
        log_file "${full_line// /$line_char}"
    else
        # 텍스트가 있는 경우: === Text === 형태로 계산
        local text_len=${#text}
        local gap_len=2 # 텍스트 양옆 공백 (한 칸씩)
        local remaining_len=$((TERM_WIDTH - text_len - gap_len))
        local left_len=$((remaining_len / 2))
        local right_len=$((remaining_len - left_len))

        # 좌우 구분선 생성
        local left_bar=""
        local right_bar=""
        printf -v left_bar '%*s' "$left_len"
        printf -v right_bar '%*s' "$right_len"
        
        # 화면 출력 (색상 포함)
        echo -e "${WHITE}${left_bar// /$line_char} ${text} ${right_bar// /$line_char}${NC}"
        # 파일 로그 (색상 제거)
        log_file "${left_bar// /$line_char} ${text} ${right_bar// /$line_char}"
    fi
}

# Header Printing (중앙 정렬)
print_header() {
    local title="[$AUDIT_CODE] $1"
    local title_len=${#title}
    
    # 중앙 정렬을 위한 좌측 패딩 계산
    local padding_len=$(( (TERM_WIDTH - title_len) / 2 ))
    local padding=""
    if [ $padding_len -gt 0 ]; then
        printf -v padding '%*s' "$padding_len" ""
    fi

    # 상단 구분선
    echo -e "${WHITE}$(print_line_with_text)${NC}" 
    # 중앙 정렬된 제목
    echo -e "${WHITE}${padding}${title}${NC}"
    # 하단 구분선
    echo -e "${WHITE}$(print_line_with_text)${NC}"

    # 로그 파일 기록
    log_file "$(print_line_with_text)"
    log_file "${padding}${title}"
    log_file "$(print_line_with_text)"
}

# Phase Header (임시 어댑터)
log_phase_header() {
    local phase_name="$1"
    print_line_with_text "$phase_name"
}

# ==============================================================================
# [ Global Variables & State ]
# ==============================================================================
detect_status="N/A"
detect_security_source_uri=""
detect_allowed_origins="[]"
detect_service_running=false
detect_update_package_list=0
detect_autoclean_interval=0
detect_unattended_upgrade=0
detect_pending_updates="[]"

remediate_status="PASS"
remediate_security_source_uri=""
remediate_allowed_origins="[]"
remediate_service_running=false
remediate_update_package_list=0
remediate_download_upgradeable=false
remediate_autoclean_interval=0
remediate_unattended_upgrade=0
remediate_pending_updates="[]"

DETECT_FAILURES=()
BACKUP_LIST=()
BACKUP_DIR="${DIR}/backup/U-42"
files_checked="[]"

# System Info
DISTRO_ID=$(lsb_release -is 2>/dev/null || echo "Ubuntu")
DISTRO_CODENAME=$(lsb_release -cs 2>/dev/null || echo "unknown")
SECURITY_ORIGIN="${DISTRO_ID}:${DISTRO_CODENAME}-security"
UBUNTU_SECURITY_REPO=security.ubuntu.com

# ==============================================================================
# [ Utility Functions ]
# ==============================================================================

backup() {
    local src="$1"
    local ts base name dest
    
    [ ! -d "$BACKUP_DIR" ] && mkdir -p "$BACKUP_DIR"

    if [ ! -f "$src" ]; then
        log_info "Backup skip: File not found ($src)"
        backup_status="FAIL" 
        return
    fi

    ts="${SESSION_TIME}"
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    dest="$BACKUP_DIR/$name"

    if cp -p -- "$src" "$dest" 2>/dev/null; then
        log_backup "$src -> $name"
        BACKUP_LIST+=("$dest")
        backup_status="PASS"
    else
        log_error "Backup failed: $src"
        backup_status="ERROR"
    fi
}

add_checked_file(){
    local f="$1"
    [ -z "$files_checked" ] && files_checked="[]"
    if [ "$files_checked" == "[]" ]; then
        files_checked="[\"$f\"]"
    else
        files_checked="${files_checked%]}, \"$f\"]"
    fi
}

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
    local single_value=$(apt-config dump 2>/dev/null | grep "^${config_key} " | sed 's/.*"\(.*\)".*/\1/')
    if [ -n "$single_value" ] && [ "$single_value" != '""' ]; then result_array+=("$single_value"); fi
    while IFS= read -r line; do
        local value=$(echo "$line" | sed 's/.*"\(.*\)".*/\1/')
        if [ -n "$value" ] && [ "$value" != '""' ]; then result_array+=("$value"); fi
    done < <(apt-config dump 2>/dev/null | grep "^${config_key}:: ")
    array_to_json "${result_array[@]}"
}

wait_for_apt_lock() {
    local max_wait=300
    local waited=0
    
    if fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1; then
        log_info "Waiting for APT lock to be released..."
        while fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1; do
            if [ $waited -ge $max_wait ]; then
                log_error "APT lock timeout."
                return 1
            fi
            sleep 5
            waited=$((waited + 5))
        done
        log_info "APT lock released."
    fi
    return 0
}

verify_security_repo_access() {
    if ! ping -c 1 -W 4 $UBUNTU_SECURITY_REPO &>/dev/null; then
        log_error "Cannot reach security repository ($UBUNTU_SECURITY_REPO)"
        return 1
    fi
    return 0
}

# ==============================================================================
# [ Detection Functions ]
# ==============================================================================

check_unattended_services() {
    if ! dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q "install ok installed"; then
        DETECT_FAILURES+=("Package 'unattended-upgrades' is not installed.")
        detect_service_running=false
        return 1
    fi

    if systemctl is-active --quiet unattended-upgrades.service; then
        detect_service_running=true
        return 0
    else
        DETECT_FAILURES+=("Service 'unattended-upgrades' is not running.")
        detect_service_running=false
        return 1
    fi
}

check_pending_security_updates() {
    if ! apt-get update -qq 2>/dev/null; then
        DETECT_FAILURES+=("Failed to update APT package lists (Network/Repo issue).")
        return 1
    fi

    local pending_list=()
    while IFS= read -r line; do
        if echo "$line" | grep -qE "\s${DISTRO_CODENAME}-security\s"; then
            local pkg=$(echo "$line" | awk '{print $2}')
            pending_list+=("$pkg")
        fi
    done < <(apt-get -s dist-upgrade 2>/dev/null | grep "^Inst")

    if [ ${#pending_list[@]} -eq 0 ]; then
        detect_pending_updates="[]"
        return 0
    else
        DETECT_FAILURES+=("Found ${#pending_list[@]} pending security update(s).")
        detect_pending_updates=$(array_to_json "${pending_list[@]}")
        return 1
    fi
}

check_security_sources() {
    add_checked_file "/etc/apt/sources.list"
    local security_found=false
    local uri=""

    while IFS= read -r line; do
        if echo "$line" | grep -q "$UBUNTU_SECURITY_REPO"; then
            security_found=true
            uri=$(echo "$line" | awk '{print $2}')
            break
        fi
    done < <(apt-cache policy 2>/dev/null | grep -E "http.*security")

    if [ "$security_found" = true ]; then
        detect_security_source_uri="$uri"
        return 0
    else
        DETECT_FAILURES+=("Security repository is not configured in APT policy.")
        detect_security_source_uri=""
        return 1
    fi
}

check_allowed_origins() {
    add_checked_file "/etc/apt/apt.conf.d/50unattended-upgrades"
    local origins_json=$(parse_apt_config_array "Unattended-Upgrade::Allowed-Origins")
    local origins_list=()
    
    if [ "$origins_json" != "[]" ]; then
        while IFS= read -r origin; do
            origin=$(echo "$origin" | sed 's/^[[:space:]]*"//; s/"[[:space:]]*,*$//')
            [ -n "$origin" ] && origins_list+=("$origin")
        done < <(echo "$origins_json" | grep -o '"[^"]*"')
    fi

    local has_security=false
    for origin in "${origins_list[@]}"; do
        if [ "$origin" = "$SECURITY_ORIGIN" ]; then
            has_security=true; break
        fi
        if echo "$origin" | grep -qE '\$\{distro_id\}:\$\{distro_codename\}-security'; then
            has_security=true; break
        fi
    done

    detect_allowed_origins="$origins_json"
    if [ "$has_security" = true ]; then
        return 0
    else
        DETECT_FAILURES+=("Security origin is not in Unattended-Upgrade::Allowed-Origins.")
        return 1
    fi
}

check_auto_upgrade_rules() {
    add_checked_file "/etc/apt/apt.conf.d/20auto-upgrades"
    detect_update_package_list=$(apt-config dump 2>/dev/null | grep "APT::Periodic::Update-Package-Lists" | grep -o '"[0-9]*"' | tr -d '"')
    detect_download_upgradeable=$(apt-config dump 2>/dev/null | grep "APT::Periodic::Download-Upgradeable-Packages" | grep -o '"[0-9]*"' | tr -d '"')
    detect_autoclean_interval=$(apt-config dump 2>/dev/null | grep "APT::Periodic::AutocleanInterval" | grep -o '"[0-9]*"' | tr -d '"')
    detect_unattended_upgrade=$(apt-config dump 2>/dev/null | grep "APT::Periodic::Unattended-Upgrade" | grep -o '"[0-9]*"' | tr -d '"')

    # Defaults
    detect_update_package_list=${detect_update_package_list:-0}
    detect_download_upgradeable=${detect_download_upgradeable:-0}
    detect_autoclean_interval=${detect_autoclean_interval:-0}
    detect_unattended_upgrade=${detect_unattended_upgrade:-0}

    [ "$detect_download_upgradeable" -gt 0 ] && detect_download_upgradeable=true || detect_download_upgradeable=false

    if [ "$detect_unattended_upgrade" -gt 0 ]; then
        return 0
    else
        DETECT_FAILURES+=("Automatic security updates are disabled (APT::Periodic::Unattended-Upgrade).")
        return 1
    fi
}

# ==============================================================================
# [ Remediation Functions ]
# ==============================================================================

remediate_unattended_service() {
    log_info "Configuring unattended-upgrades service..."
    
    if ! dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q "install ok installed"; then
        log_info "Installing package 'unattended-upgrades'..."
        if apt-get install -y unattended-upgrades >/dev/null 2>&1; then
            log_patched "Package 'unattended-upgrades' installed."
        else
            log_error "Failed to install package 'unattended-upgrades'."
            return 1
        fi
    fi

    if systemctl enable --now unattended-upgrades.service >/dev/null 2>&1; then
        log_patched "Service 'unattended-upgrades' enabled and started."
        remediate_service_running=true
        return 0
    else
        log_error "Failed to enable service."
        return 1
    fi
}

remediate_security_sources() {
    log_info "Configuring security repository..."
    local sources_file="/etc/apt/sources.list"
    
    backup "$sources_file"

    local temp_file="${sources_file}.tmp.$$"
    cp "$sources_file" "$temp_file"

    cat >> "$temp_file" <<EOF

# Security repository (added by U-42 audit)
deb http://${UBUNTU_SECURITY_REPO}/ubuntu ${DISTRO_CODENAME}-security main restricted
deb http://${UBUNTU_SECURITY_REPO}/ubuntu ${DISTRO_CODENAME}-security universe
deb http://${UBUNTU_SECURITY_REPO}/ubuntu ${DISTRO_CODENAME}-security multiverse
EOF

    if mv "$temp_file" "$sources_file"; then
        log_patched "Added security repository to sources.list."
        
        log_info "Updating APT cache..."
        wait_for_apt_lock
        apt-get update -qq >/dev/null 2>&1
        log_info "APT cache update completed."
        
        remediate_security_source_uri="http://${UBUNTU_SECURITY_REPO}/ubuntu"
        return 0
    else
        log_error "Failed to update sources.list."
        rm -f "$temp_file"
        return 1
    fi
}

remediate_allowed_origins() {
    log_info "Configuring Allowed-Origins..."
    local config_file="/etc/apt/apt.conf.d/50unattended-upgrades"
    
    if [ ! -f "$config_file" ]; then
        mkdir -p "$(dirname "$config_file")"
        echo 'Unattended-Upgrade::Allowed-Origins {};' > "$config_file"
    fi
    
    backup "$config_file"
    
    local temp_file="${config_file}.tmp.$$"
    cp "$config_file" "$temp_file"

    if grep -q "Unattended-Upgrade::Allowed-Origins {" "$temp_file"; then
        sed -i "/Unattended-Upgrade::Allowed-Origins {/a\\    \"${DISTRO_ID}:${DISTRO_CODENAME}-security\";" "$temp_file"
    else
        sed -i "s/Unattended-Upgrade::Allowed-Origins[[:space:]]*{/Unattended-Upgrade::Allowed-Origins {\n    \"${DISTRO_ID}:${DISTRO_CODENAME}-security\";/" "$temp_file"
    fi

    if mv "$temp_file" "$config_file"; then
        log_patched "Added security origin to Allowed-Origins."
        remediate_allowed_origins=$(parse_apt_config_array "Unattended-Upgrade::Allowed-Origins")
        return 0
    else
        log_error "Failed to update configuration file."
        rm -f "$temp_file"
        return 1
    fi
}

remediate_auto_upgrade_rules() {
    log_info "Configuring auto-upgrade schedule..."
    local config_file="/etc/apt/apt.conf.d/20auto-upgrades"
    
    if [ -f "$config_file" ]; then
        backup "$config_file"
    else
        mkdir -p "$(dirname "$config_file")"
    fi

    local temp_file="${config_file}.tmp.$$"
    cat > "$temp_file" <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Download-Upgradeable-Packages "0";
APT::Periodic::AutocleanInterval "0";
APT::Periodic::Unattended-Upgrade "1";
EOF

    if mv "$temp_file" "$config_file"; then
        chmod 644 "$config_file"
        log_patched "Updated auto-upgrade rules (Periodic::Unattended-Upgrade \"1\")."
        remediate_update_package_list=1
        remediate_unattended_upgrade=1
        return 0
    else
        log_error "Failed to update auto-upgrades config."
        rm -f "$temp_file"
        return 1
    fi
}

remediate_apply_patches() {
    log_info "Starting security patch application process..."
    
    wait_for_apt_lock
    verify_security_repo_access || return 1

    log_info "Updating package lists..."
    if ! apt-get update -qq >/dev/null 2>&1; then
        log_error "Failed to update package lists."
        return 1
    fi
    log_info "Package lists updated."

    log_info "Performing dry-run..."
    if ! unattended-upgrade --dry-run -v >/dev/null 2>&1; then
        log_error "Dry-run failed. Check logs for details."
    fi

    log_info "Applying patches using unattended-upgrade (This may take time)..."
    local upgrade_output=$(mktemp)
    
    if timeout 600 unattended-upgrade -v -d > "$upgrade_output" 2>&1; then
        if grep -qi "Packages that were successfully upgraded" "$upgrade_output"; then
             log_patched "Security packages successfully upgraded."
             cat "$upgrade_output" | grep "successfully upgraded" -A 5 | while read line; do log_file "$line"; done
        elif grep -qi "No packages found" "$upgrade_output"; then
             log_info "No packages needed upgrading."
        else
             log_patched "Unattended-upgrade finished (See logs for details)."
        fi
    else
        log_error "Unattended-upgrade failed or timed out."
        rm -f "$upgrade_output"
        return 1
    fi
    rm -f "$upgrade_output"

    local remaining_list=()
    while IFS= read -r line; do
        if echo "$line" | grep -qE "\s${DISTRO_CODENAME}-security\s"; then
            local pkg=$(echo "$line" | awk '{print $2}')
            remaining_list+=("$pkg")
        fi
    done < <(apt-get -s dist-upgrade 2>/dev/null | grep "^Inst")
    
    remediate_pending_updates=$(array_to_json "${remaining_list[@]}")
    
    if [ ${#remaining_list[@]} -eq 0 ]; then
        log_ok "All security updates applied."
        return 0
    else
        log_info "${#remaining_list[@]} updates still pending (Manual reboot may be required)."
        return 0
    fi
}

# ==============================================================================
# [ Report Generation ]
# ==============================================================================
JSON_FILE="${DIR}/results/U-42.json"
REPORT_TIMESTAMP="${SESSION_TIME:0:4}-${SESSION_TIME:4:2}-${SESSION_TIME:6:2}T${SESSION_TIME:9:2}:${SESSION_TIME:11:2}:${SESSION_TIME:13:2}$(date "+%z")"

generate_report() {
    local detect_download_json="false"
    local remediate_download_json="false"
    [ "$detect_download_upgradeable" = true ] && detect_download_json="true"
    [ "$remediate_download_upgradeable" = true ] && remediate_download_json="true"

    local result_dir=$(dirname "$JSON_FILE")
    [ ! -d "$result_dir" ] && mkdir -p "$result_dir"

    local json_content=$(cat <<EOF
{
  "date": "$REPORT_TIMESTAMP",
  "control_family": ["CM-7"],
  "check_target": "Apply the latest security patches and vendor recommendations",
  "payload": {
    "severity": "high",
    "files_checked": $files_checked
  },
  "results": [
    {
      "phase": "detect",
      "status": "$detect_status",
      "security_source_uri_applied": "$detect_security_source_uri",
      "allowed_origins": $detect_allowed_origins,
      "auto_upgrade_service_running": $detect_service_running,
      "auto_upgrade_rules": {
        "update_package_list": $detect_update_package_list,
        "download_upgradeable_packages": $detect_download_json,
        "auto_clean_interval": $detect_autoclean_interval,
        "unattended_upgrade": $detect_unattended_upgrade
      },
      "pending_security_updates": $detect_pending_updates
    },
    {
      "phase": "remediate",
      "status": "$remediate_status",
      "security_source_uri_applied": "$remediate_security_source_uri",
      "allowed_origins": $remediate_allowed_origins,
      "auto_upgrade_service_running": $remediate_service_running,
      "auto_upgrade_rules": {
        "update_package_list": $remediate_update_package_list,
        "download_upgradeable_packages": $remediate_download_json,
        "auto_clean_interval": $remediate_autoclean_interval,
        "unattended_upgrade": $remediate_unattended_upgrade
      },
      "pending_security_updates": $remediate_pending_updates
    }
  ]
}
EOF
)
    echo "$json_content" > "$JSON_FILE"
}

# ==============================================================================
# [ Main Execution Flow ]
# ==============================================================================

# 1. Argument Parsing (Silent)
MODE_REMEDIATION=false
MODE_AUTO_CONFIRM=false
CONFIG_FILE_PATH=""

while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--fix) MODE_REMEDIATION=true; shift ;;
        -y|--yes) MODE_AUTO_CONFIRM=true; shift ;;
        -c|--config) CONFIG_FILE_PATH="$2"; shift 2 ;;
        *) shift ;;
    esac
done

if [[ -n "$CONFIG_FILE_PATH" && -r "$CONFIG_FILE_PATH" ]]; then
    source "$CONFIG_FILE_PATH"
fi

# 2. Header Output
print_header "$AUDIT_DESCRIPTION"
log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"

# 3. Detection Phase
check_unattended_services
check_security_sources
check_allowed_origins
check_auto_upgrade_rules
check_pending_security_updates

# Print Checked Files
files_checked_clean=$(echo "$files_checked" | sed 's/[][]//g; s/"//g')
IFS=',' read -ra FILE_ARR <<< "$files_checked_clean"
for f in "${FILE_ARR[@]}"; do
    f=$(echo "$f" | xargs)
    [ -n "$f" ] && log_info "assessment file: $f"
done

log_phase_header "Detect Result"

if [ ${#DETECT_FAILURES[@]} -eq 0 ]; then
    detect_status="PASS"
    log_ok "Detect Status: PASS"
else
    detect_status="FAIL"
    log_detected "Detect Status: FAIL"
    for fail_msg in "${DETECT_FAILURES[@]}"; do
        log_detected "$fail_msg"
    done
fi

echo -e "${WHITE}$(print_line_with_text)${NC}" 
log_file "$(print_line_with_text)"


# 4. Remediation Phase
if [ "$detect_status" = "FAIL" ]; then
    
    # Check User Intent
    DO_REMEDIATE="no"
    if [ "$MODE_REMEDIATION" = true ]; then
        if [ "$MODE_AUTO_CONFIRM" = true ]; then
            DO_REMEDIATE="yes"
            log_info "Do you want to remediate? (Y/n): yes (auto-confirm)"
        else
            read -rp "Do you want to remediate? (Y/n): " answer
            case "$answer" in
                [Yy]|"") DO_REMEDIATE="yes" ;;
                *) DO_REMEDIATE="no" ;;
            esac
            log_file "[INFO] Do you want to remediate? (Y/n): $DO_REMEDIATE"
        fi
    else
        log_info "Remediation mode not enabled (use -f). Skipping remediation."
    fi

    if [ "$DO_REMEDIATE" = "yes" ]; then
        remediate_security_sources
        remediate_unattended_service
        remediate_allowed_origins
        remediate_auto_upgrade_rules
        remediate_apply_patches
        
        log_phase_header "Remediate Result"
        
        if [ "$remediate_service_running" = true ] && \
           [ "$remediate_unattended_upgrade" -eq 1 ] && \
           [ -n "$remediate_security_source_uri" ]; then
             remediate_status="PASS"
             log_ok "Remediate Status: PASS"
             log_ok "Core security infrastructure configured."
        else
             remediate_status="FAIL"
             log_error "Remediate Status: FAIL"
             log_error "Some configurations failed."
        fi
        
        echo -e "${WHITE}$(print_line_with_text)${NC}"
        log_file "$(print_line_with_text)"
    else
        log_info "Remediation skipped by user."
        remediate_status="N/A"
    fi
else
    remediate_status="PASS"
    remediate_security_source_uri="$detect_security_source_uri"
    remediate_allowed_origins="$detect_allowed_origins"
    remediate_service_running=$detect_service_running
    remediate_update_package_list=$detect_update_package_list
    remediate_download_upgradeable=$detect_download_upgradeable
    remediate_autoclean_interval=$detect_autoclean_interval
    remediate_unattended_upgrade=$detect_unattended_upgrade
    remediate_pending_updates="$detect_pending_updates"
fi

# 5. Report & Footer
generate_report

log_info "$LOG_FILE"
log_info "$JSON_FILE"
for bfile in "${BACKUP_LIST[@]}"; do
    log_info "$bfile"
done

exit 0