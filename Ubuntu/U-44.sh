#!/bin/bash

# ==============================================================================
# [Safety Check] Check Root Privileges
# ==============================================================================
check_root_privilege(){
    if [ "${EUID:-$(id -u)}" -ne 0 ]; then
        echo -e "\033[0;31m[FATAL] This script must be run as root.\033[0m" >&2
        echo -e "\033[0;37mTry running with: sudo $0\033[0m" >&2
        exit 1
    fi
}
check_root_privilege
# ==============================================================================

# ==============================================================================
# KISA Security Check Script - U-44 (Sed-First & Usermod Strategy)
# Prohibit UID 0 for Non-Root Account
# ==============================================================================
AUDIT_CODE="U-44"
SESSION_TIME=$(date "+%Y%m%d_%H%M%S")
AUDIT_DESCRIPTION="Prohibit UID 0 for Non-Root Account"
DIR="$(cd "$(dirname "$0")" && pwd)"

# ==============================================================================
# [ Logging Package ]
# ==============================================================================
LOG_FILE="${DIR}/logs/U-44.log"
[ ! -d "$(dirname "$LOG_FILE")" ] && mkdir -p "$(dirname "$LOG_FILE")"

WHITE='\033[37m'
GREEN='\033[32m'
YELLOW='\033[33m'
RED='\033[31m'
BOLD='\033[1m'
NC='\033[0m'

TERM_WIDTH=70

log_file() {
    local msg="$*"
    msg="$(printf '%s' "$msg" | sed -r 's/\x1B\[[0-9;]*[mK]//g')"
    printf '[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$msg" >> "$LOG_FILE"
}

log() { echo -e "$*"; log_file "$*"; }
log_info() { echo -e "${WHITE}[INFO] $1${NC}"; log_file "[INFO] $1"; }
log_ok() { echo -e "${GREEN}${BOLD}[OK] $1${NC}"; log_file "[OK] $1"; }
log_detected() { echo -e "${YELLOW}${BOLD}[DETECTED] $1${NC}"; log_file "[DETECTED] $1"; }
log_error() { echo -e "${RED}${BOLD}[ERROR] $1${NC}"; log_file "[ERROR] $1"; }
log_backup() { echo -e "${WHITE}[BACKUP] $1${NC}"; log_file "[BACKUP] $1"; }
log_patched() { echo -e "${GREEN}${BOLD}[PATCHED] $1${NC}"; log_file "[PATCHED] $1"; }

print_line_with_text() {
    local text="$1"
    local line_char="="
    if [ -z "$text" ]; then
        local full_line=""
        printf -v full_line '%*s' "$TERM_WIDTH"
        echo "${full_line// /$line_char}"
        log_file "${full_line// /$line_char}"
    else
        local text_len=${#text}
        local gap_len=2 
        local remaining_len=$((TERM_WIDTH - text_len - gap_len))
        local left_len=$((remaining_len / 2))
        local right_len=$((remaining_len - left_len))
        local left_bar=""
        local right_bar=""
        printf -v left_bar '%*s' "$left_len"
        printf -v right_bar '%*s' "$right_len"
        echo -e "${WHITE}${left_bar// /$line_char} ${text} ${right_bar// /$line_char}${NC}"
        log_file "${left_bar// /$line_char} ${text} ${right_bar// /$line_char}"
    fi
}

print_header() {
    local title="[$AUDIT_CODE] $1"
    local title_len=${#title}
    local padding_len=$(( (TERM_WIDTH - title_len) / 2 ))
    local padding=""
    if [ $padding_len -gt 0 ]; then
        printf -v padding '%*s' "$padding_len" ""
    fi
    echo -e "${WHITE}$(print_line_with_text)${NC}" 
    echo -e "${WHITE}${padding}${title}${NC}"
    echo -e "${WHITE}$(print_line_with_text)${NC}"
    log_file "$(print_line_with_text)"
    log_file "${padding}${title}"
    log_file "$(print_line_with_text)"
}

# ==============================================================================
# [ Initial Settings ]
# ==============================================================================
detect_status="N/A"
remediate_status="PASS"
BACKUP_DIR="${DIR}/backup/U-44"
backup_status="N/A"

backup() {
    local src="$1"
    local ts base name dest
    if [ ! -f "$src" ]; then
        log_backup "$src no backup"
        backup_status="FAIL"
        return
    fi
    [ ! -d "$BACKUP_DIR" ] && mkdir -p "$BACKUP_DIR"
    ts="${SESSION_TIME}"
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    dest="${BACKUP_DIR}/${name}"
    if cp -p "$src" "$dest" 2>/dev/null; then
        backup_status="PASS"
        log_backup "$src -> $name"
    else
        backup_status="ERROR"
        log_error "Backup failed: An error occured while copying $src"
    fi
}

JSON_FILE="${DIR}/results/U-44.json"
REPORT_TIMESTAMP="${SESSION_TIME:0:4}-${SESSION_TIME:4:2}-${SESSION_TIME:6:2}T${SESSION_TIME:9:2}:${SESSION_TIME:11:2}:${SESSION_TIME:13:2}$(date "+%z")"
files_checked="[]"
add_checked_file(){
    local f="$1"
    [ -z "$files_checked" ] && files_checked="[]"
    if [ "$files_checked" == "[]" ]; then
        files_checked="[\"$f\"]"
    else
        files_checked="${files_checked%]}, \"$f\"]"
    fi
}
init_path() {
    [ ! -d "$(dirname "$LOG_FILE")" ] && mkdir -p "$(dirname "$LOG_FILE")"
    [ ! -d "$(dirname "$JSON_FILE")" ] && mkdir -p "$(dirname "$JSON_FILE")"
}

# ==============================================================================
# [ Standard Arguments ]
# ==============================================================================
MODE_REMEDIATION=false
MODE_AUTO_CONFIRM=false
MODE_NO_REMEDIATE=false
while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--fix) MODE_REMEDIATION=true; shift ;;
        -y|--yes) MODE_AUTO_CONFIRM=true; shift ;;
        -n|--no)  MODE_NO_REMEDIATE=true; shift ;;
        -c|--config) log_info "No config option supported"; shift 2 ;;
        -h|--help) echo "Usage: $0 [-f|--fix] [-y|--yes] [-n|--no]"; exit 0 ;;
        *) log_error "Unknown option: $1"; exit 1 ;;
    esac
done

# ==============================================================================
# [ Main Logic ]
# ==============================================================================
declare -a VULN_USERS
detect_json_list="[]"
remediate_json_list="[]"

detect() {
    print_header "$AUDIT_DESCRIPTION"
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    log_info "assessment file: /etc/passwd" 
    add_checked_file "/etc/passwd"

    VULN_USERS=()
    detect_status="PASS"
    log_info "Checking for non-root accounts with UID 0..."

    while IFS=: read -r username password uid gid gecos home shell; do
        if [ "$uid" -eq 0 ] && [ "$username" != "root" ]; then
            log_detected "Found account '$username' with UID 0"
            VULN_USERS+=("$username")
            detect_status="FAIL"
            if [ "$detect_json_list" == "[]" ]; then
                detect_json_list="[ { \"name\": \"$username\", \"uid\": 0 }"
            else
                detect_json_list="${detect_json_list}, { \"name\": \"$username\", \"uid\": 0 }"
            fi
        fi
    done < /etc/passwd

    if [ "$detect_json_list" != "[]" ]; then detect_json_list="${detect_json_list} ]"; fi

    if [ "$detect_status" == "PASS" ]; then
        log_ok "No non-root accounts with UID 0 found."
    else
        log_detected "Total ${#VULN_USERS[@]} account(s) found with UID 0."
    fi

    print_line_with_text "Detect Result"
    if [[ "$detect_status" == "FAIL" ]]; then
        log_detected "Detect status: $detect_status"
        log_detected "Non-rot accounts with UID 0: $(IFS=', '; echo "${VULN_USERS[*]}")"
    else
        log_ok "Detect status: $detect_status"
    fi
    print_line_with_text ""
}

remediate() {
    if [ "$MODE_REMEDIATION" != true ]; then
        log_info "Remediation mode disabled. Skipping remediation."
        remediate_status="SKIPPED"
        return
    fi
    if [ "$detect_status" != "FAIL" ]; then
        log_info "Not vulnerable. Remediation skipped."
        remediate_status="PASS"
        return
    fi

    local DO_REMEDIATE="no"
    if [ "$MODE_NO_REMEDIATE" = true ]; then
        DO_REMEDIATE="no"
    elif [ "$MODE_AUTO_CONFIRM" = true ]; then
        DO_REMEDIATE="yes"
    else
        read -rp "Do you want to remediate? (Y/n): " answer
        case "$answer" in
            [Yy]|"") DO_REMEDIATE="yes" ;;
            [Nn]) DO_REMEDIATE="no" ;;
            *) DO_REMEDIATE="yes" ;;
        esac
    fi
    log_file "[INFO] Do you want to remediate? (Y/n): $DO_REMEDIATE"

    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Remediation skipped by user request."
        remediate_status="SKIPPED"
        return
    fi

    backup "/etc/passwd"
    if [ "$backup_status" != "PASS" ]; then
        log_error "Backup failed. Aborting remediation."
        remediate_status="FAIL"
        return
    fi

    local success_count=0
    local fail_count=0
    local reboot_required=false

    # Calculate starting UID (>= 1000)
    local max_uid=$(awk -F: '$3 >= 1000 {print $3}' /etc/passwd | sort -nr | head -n1)
    if [ -z "$max_uid" ]; then max_uid=999; fi
    local current_target_uid=$((max_uid + 1))

    for user in "${VULN_USERS[@]}"; do
        log_info "Remediating user: $user (Current UID: 0)"

        # 1. First Modification: Direct file edit using sed
        # This detaches the username from UID 0, preventing 'process in use' errors in subsequent commands.
        log_info "Step 1: Modifying /etc/passwd directly using sed to detach UID..."
        sed -i "s/^${user}:x:0:/${user}:x:${current_target_uid}:/" /etc/passwd
        
        # Verify sed modification
        local check_uid=$(grep "^${user}:" /etc/passwd | cut -d: -f3)
        
        if [ "$check_uid" -eq "$current_target_uid" ]; then
            log_patched "Verified: UID for '$user' updated to $current_target_uid in /etc/passwd."
            
            # 2. Second Modification: Attempt usermod
            # Now that the user is no longer mapped to UID 0, usermod should not conflict with root processes.
            log_info "Step 2: Executing usermod to finalize account settings..."
            if usermod -u "$current_target_uid" "$user" 2>/dev/null; then
                log_info "usermod executed successfully."
            else
                # Even if usermod says 'no changes', it means the account is consistent.
                log_info "usermod completed (Note: UID was already changed by sed)."
            fi

            # 3. Handle Home Directory
            local home_dir=$(getent passwd "$user" | cut -d: -f6)
            if [ "$home_dir" == "/root" ]; then
                log_info "Home directory is '/root'. Skipping chown."
            elif [ -d "$home_dir" ] && [ "$home_dir" != "/" ]; then
                log_info "Updating ownership of home directory: $home_dir"
                chown -R "$current_target_uid" "$home_dir"
            fi
            
            reboot_required=true
            if [ "$remediate_json_list" == "[]" ]; then
                remediate_json_list="[ { \"name\": \"$user\", \"uid\": $current_target_uid }"
            else
                remediate_json_list="${remediate_json_list}, { \"name\": \"$user\", \"uid\": $current_target_uid }"
            fi
            ((success_count++))
            ((current_target_uid++))
        else
            log_error "Failed to modify UID for '$user'."
            ((fail_count++))
        fi
    done

    if [ "$remediate_json_list" != "[]" ]; then remediate_json_list="${remediate_json_list} ]"; fi

    if [ $fail_count -eq 0 ]; then
        remediate_status="PASS"
        log_ok "All identified accounts have been successfully modified."
        
        if [ "$reboot_required" = true ]; then
            log_info "IMPORTANT: Reboot is required to apply changes to currently running processes."
        fi
    else
        remediate_status="FAIL"
        log_error "Failed to verify remediation for $fail_count account(s)."
    fi

    print_line_with_text "Remediate Result"
    if [[ "$remediate_status" == "FAIL" ]]; then
        log_detected "Remediate status: $remediate_status"
    else
        log_ok "Remediate status: $remediate_status"
    fi
    
    # Remediation Detail Summary
    for user in "${VULN_USERS[@]}"; do
        # 최종 확인을 위해 /etc/passwd 다시 조회
        local final_uid=$(grep "^${user}:" /etc/passwd | cut -d: -f3)
        
        if [ -z "$final_uid" ]; then
             # sed 오류 등으로 계정 정보가 사라진 경우 (예외처리)
             log_error "User: $user - Account not found in /etc/passwd"
        elif [ "$final_uid" -eq 0 ]; then
             log_detected "User: $user (UID: 0) - Remediation Failed"
        else
             log_ok "User: $user (New UID: $final_uid) - Remediation Success"
        fi
    done

    print_line_with_text ""
    log_info "Log file: $LOG_FILE"
    log_info "Result file: $JSON_FILE"
}

write_json() {
    if [ "$detect_json_list" == "[]" ]; then detect_json_list="[]"; fi
    if [ "$remediate_json_list" == "[]" ]; then remediate_json_list="[]"; fi
    cat <<EOF > "$JSON_FILE"
{
  "date": "$REPORT_TIMESTAMP",
  "control_family": ["IA-2"],
  "check_target": "Prohibit UID 0 for Non-Root Account",
  "discussion": "Good: No account exists with the same UID as the root account.\nVulnerable: An account exists with the same UID as the root account.",
  "check_content": "If an account with UID 0 exists, verify a valid UID and change it to a different one using direct file modification followed by usermod, then reboot.",
  "fix_text": "Step 1) Modify the UID in /etc/passwd using sed to bypass process checks.\nStep 2) Run usermod to finalize account settings.\nStep 3) Reboot the system.",
  "payload": {
    "severity": "medium",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": ["Malicious Attacker", "APT Group"],
    "TTP": ["T1136.001", "T1098", "T1078.003", "T1070.006"],
    "files_checked": $files_checked
  },
  "results": [
    {
      "phase": "detect",
      "status": "$detect_status",
      "non_root_users_with_uid_0": $detect_json_list
    },
    {
      "phase": "remediate",
      "status": "$remediate_status",
      "non_root_users_with_uid_0": $remediate_json_list
    }
  ]
}
EOF
    log_info "Report saved to: $JSON_FILE"
}

main() {
    init_path
    detect
    remediate
    write_json
}

main