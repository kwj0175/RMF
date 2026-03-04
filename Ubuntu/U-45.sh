#!/bin/bash

# ==============================================================================
# [Safety Check] 루트 권한 확인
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
# KISA Security Check Script - U-45
# Check if a specific group is configured to allow the use of the 'su' command.
# ==============================================================================
# 점검 코드
AUDIT_CODE="U-45"
# 수행된 스크립트 세션의 ID 스냅샷 (각 로그별 시작 시작과는 별개)
# 헤더, 백업 파일명, JSON 파일 생성 함수에서 적절히 포맷을 변환하여 사용.
SESSION_TIME=$(date "+%Y%m%d_%H%M%S")
# 점검 항목 설명(en)
AUDIT_DESCRIPTION="Check if a specific group is configured to allow the use of the 'su' command."

# 스크립트가 위치한 디렉터리(자동 정의)
DIR="$(cd "$(dirname "$0")" && pwd)"


# ==============================================================================
# [ Logging Package ]
# ==============================================================================
LOG_FILE="${DIR}/logs/U-45.log"
[ ! -d "$(dirname "$LOG_FILE")" ] && mkdir -p "$(dirname "$LOG_FILE")" # 없으면 생성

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
# ==============================================================================


# ==============================================================================
# [초기 설정] 공통 값들 및 함수 정의
# ==============================================================================

# 단계별 상태
detect_status="N/A"      # 탐지 결과
remediate_status="PASS"  # 조치 결과

# 백업 관련
BACKUP_DIR="${DIR}/backup/U-45"        # 백업 디렉터리 경로
backup_status="N/A"

## 백업 함수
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

# 보고 JSON 관련
JSON_FILE="${DIR}/results/U-45.json"  # 보고용 JSON 파일 경로
REPORT_TIMESTAMP="${SESSION_TIME:0:4}-${SESSION_TIME:4:2}-${SESSION_TIME:6:2}T${SESSION_TIME:9:2}:${SESSION_TIME:11:2}:${SESSION_TIME:13:2}$(date "+%z")"

## 확인한 파일 등록 편의성 함수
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
    # cat으로 내보낼 때 파일 자체는 생성되지만 부모 디렉터리가 없을 수 있기 때문에 results 디렉터리도 생성
    [ ! -d "$(dirname "$LOG_FILE")" ] && mkdir -p "$(dirname "$LOG_FILE")"
    [ ! -d "$(dirname "$JSON_FILE")" ] && mkdir -p "$(dirname "$JSON_FILE")"
}
# ==============================================================================


# ==============================================================================
# [ Standard Arguments Loader ]
# ==============================================================================

# 1. 매개변수 정의
MODE_REMEDIATION=false         # 기본: 진단 모드 (Audit only)
MODE_AUTO_CONFIRM=false        # 기본: 대화형 모드 (Interactive)
MODE_NO_REMEDIATE=false        # -n 옵션이면 true
CONFIG_FILE_PATH=""            # 기본: 설정 파일 없음

# 2. 매개변수 파싱 루프
while [[ $# -gt 0 ]]; do
    case "$1" in
        -f|--fix)
            MODE_REMEDIATION=true
            shift
            ;;
        -y|--yes)
            MODE_AUTO_CONFIRM=true
            shift
            ;;
        -n|--no)
            MODE_NO_REMEDIATE=true
            shift
            ;;
        -c|--config)
            if [[ -z "$2" || "$2" == -* ]]; then
                log_error "Option '$1' requires a valid file path argument."
                exit 1
            fi
            CONFIG_FILE_PATH="$2"
            shift 2
            ;;
        -h|--help)
            echo "Usage: $0 [-c config_file] [-f|--fix] [-y|--yes] [-n|--no]"
            exit 0
            ;;
        *)
            log_error "Unknown option: $1"
            echo "Use -h for help."
            exit 1
            ;;
    esac
done

# 3. 설정 파일 로드
if [[ -n "$CONFIG_FILE_PATH" ]]; then
    if [[ ! -r "$CONFIG_FILE_PATH" ]]; then
        log_error "Configuration file specified but not found: $CONFIG_FILE_PATH"
        exit 1
    fi
    source "$CONFIG_FILE_PATH"
else
    # 기본값 사용
    :
fi
# ==============================================================================


# ==============================================================================
# [Signal Handler]
# ==============================================================================
cleanup_handler(){
    local exit_code=$?
    if [ $exit_code -ne 0 ] && [ $exit_code -ne 1 ]; then
        log_error "Script interrupted or failed unexpectedly. (Exit Code: $exit_code)"
    fi
}
trap cleanup_handler EXIT INT TERM
# ==============================================================================


# ==============================================================================
# [ U-45 Specific Variables ]
# ==============================================================================
SU_BINARY="/usr/bin/su"
su_owned_group=""
su_access_permissions=""
BF_GENERAL_USERS_COUNT=0

# 조치 후 상태
su_owned_group_after=""
su_access_permissions_after=""
# ==============================================================================


# ==============================================================================
# [ Main ]
# ==============================================================================

detect() {
    print_header "$AUDIT_DESCRIPTION"
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    log_info "Assessment file: $SU_BINARY"
    
    add_checked_file "$SU_BINARY"

    # Step 1: root 계정만 존재하는지 확인
    log_info "Checking if only root account exists (UID >= 1000)..."
    general_users=$(awk -F: '$3 >= 1000 && $3 < 65534 {print $1}' /etc/passwd 2>/dev/null)
    BF_GENERAL_USERS_COUNT=$(echo "$general_users" | grep -c . 2>/dev/null || echo 0)

    if [ -z "$general_users" ]; then
        log_ok "Only root account exists. No general users found."
        log_ok "su command restriction is not required."
        detect_status="PASS"
        su_owned_group="N/A"
        su_access_permissions="N/A"
        print_line_with_text "Detect Result"
        log_ok "Detect status: $detect_status"
        print_line_with_text ""
        return
    fi
    
    log_info "General users detected: $(echo $general_users | tr '\n' ' ')"
    
    # Step 2: /usr/bin/su 파일 존재 확인
    if [ ! -f "$SU_BINARY" ]; then
        log_error "$SU_BINARY not found."
        detect_status="ERROR"
        print_line_with_text "Detect Result"
        log_error "Detect status: $detect_status"
        print_line_with_text ""
        return
    fi
    
    # Step 3: su 바이너리의 권한 및 그룹 확인
    log_info "Checking $SU_BINARY permissions and group ownership..."
    
    su_access_permissions=$(stat -c "%a" "$SU_BINARY" 2>/dev/null)
    su_owned_group=$(stat -c "%G" "$SU_BINARY" 2>/dev/null)
    
    log_info "Current permissions: $su_access_permissions"
    log_info "Current group ownership: $su_owned_group"
    
    # Step 4: 취약성 판정
    is_vulnerable=false
    
    if [ "$su_access_permissions" != "4750" ]; then
        log_detected "Permission is not 4750 (current: $su_access_permissions)"
        is_vulnerable=true
    fi
    
    if [ "$su_owned_group" == "root" ]; then
        log_detected "Group ownership is 'root' (not separated to a dedicated group)"
        is_vulnerable=true
    fi
    
    if [ "$is_vulnerable" = true ]; then
        detect_status="FAIL"
    else
        log_ok "su command is properly restricted to group '$su_owned_group' with permission 4750"
        detect_status="PASS"
    fi

    print_line_with_text "Detect Result"
    if [[ "$detect_status" == "FAIL" ]]; then
        log_detected "Detect status: $detect_status"
    else
        log_ok "Detect status: $detect_status"
    fi
    if [ "$su_owned_group" == "root" ]; then
        log_detected "Detected su owner group: $su_owned_group"
    else
        log_ok "Detected su owner group: $su_owned_group"
    fi
    if [ "$su_access_permissions" == "4750" ]; then
        log_ok "Current su permission: $su_access_permissions"
    else
        log_detected "Current su permission: $su_access_permissions"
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

    print_line_with_text "Remediation Process"
    
    # 백업 수행
    backup "$SU_BINARY"
    
    if [ "$backup_status" == "ERROR" ]; then
        log_error "Backup failed. Remediation aborted."
        remediate_status="FAIL"
        print_line_with_text "Remediate Result"
        log_error "Remediate status: $remediate_status"
        print_line_with_text ""
        return
    fi
    
    # 조치 수행
    remediate_status="PASS"
    
    # 1. 그룹 소유권 변경 (필요 시)
    if [ "$su_owned_group" == "root" ]; then
        # wheel 그룹이 존재하는지 확인
        if ! getent group wheel >/dev/null 2>&1; then
            log_info "Creating 'wheel' group..."
            if groupadd wheel >/dev/null 2>&1; then
                log_patched "Group 'wheel' created successfully."
            else
                log_error "Failed to create 'wheel' group."
                remediate_status="FAIL"
            fi
        else
            log_info "Group 'wheel' already exists."
        fi
        
        if [ "$remediate_status" == "PASS" ]; then
            log_info "Changing group ownership of $SU_BINARY to 'wheel'..."
            if chgrp wheel "$SU_BINARY" 2>/dev/null; then
                log_patched "Group ownership changed to 'wheel'."
                
                # chgrp 후 권한이 750으로 변경되므로 4750으로 복원
                log_info "Restoring setuid bit and setting permission to 4750..."
                if chmod 4750 "$SU_BINARY" 2>/dev/null; then
                    log_patched "Permissions set to 4750 after group change."
                else
                    log_error "Failed to set permissions to 4750."
                    remediate_status="FAIL"
                fi
            else
                log_error "Failed to change group ownership."
                remediate_status="FAIL"
            fi
        fi
    else
        log_info "Group ownership is already separated from 'root' (current: $su_owned_group). Keeping existing group."
        
        # 2. 권한 변경 (그룹이 root가 아닌 경우)
        if [ "$su_access_permissions" != "4750" ] && [ "$remediate_status" == "PASS" ]; then
            log_info "Changing permissions of $SU_BINARY to 4750..."
            if chmod 4750 "$SU_BINARY" 2>/dev/null; then
                log_patched "Permissions changed to 4750."
            else
                log_error "Failed to change permissions."
                remediate_status="FAIL"
            fi
        fi
    fi
    
    # 조치 후 재검증
    if [ "$remediate_status" == "PASS" ]; then
        log_info "Verifying remediation..."
        
        su_access_permissions_after=$(stat -c "%a" "$SU_BINARY" 2>/dev/null)
        su_owned_group_after=$(stat -c "%G" "$SU_BINARY" 2>/dev/null)
        
        log_info "After remediation - Permissions: $su_access_permissions_after, Group: $su_owned_group_after"
        
        if [ "$su_access_permissions_after" == "4750" ] && [ "$su_owned_group_after" != "root" ]; then
            log_ok "Remediation verified successfully."
            remediate_status="PASS"
        else
            log_error "Remediation verification failed."
            remediate_status="FAIL"
        fi
    fi

    print_line_with_text "Remediate Result"
    if [[ "$remediate_status" == "FAIL" ]]; then
        log_detected "Remediate status: $remediate_status"
    else
        log_ok "Remediate status: $remediate_status"
    fi
    if [ "$su_owned_group_after" == "root" ]; then
        log_detected "Remediate Failed to change su owner group: $su_owned_group_after"
    else
        log_ok "Successfully remediated su owner group: $su_owned_group_after"
    fi
    if [ "$su_access_permissions_after" == "4750" ]; then
        log_ok "Current su permission: $su_access_permissions_after"
    else
        log_detected "Current su permission: $su_access_permissions_after"
    fi
    print_line_with_text ""

    log_info "Log file: $LOG_FILE"
    log_info "Result file: $JSON_FILE"
    if [ "$backup_status" == "PASS" ]; then
        log_info "Backup directory: $BACKUP_DIR"
    fi
}

write_json() {
    # 조치 후 값 설정 (조치하지 않았으면 원본 값 사용)
    if [ -z "$su_owned_group_after" ]; then
        su_owned_group_after="$su_owned_group"
    fi
    if [ -z "$su_access_permissions_after" ]; then
        su_access_permissions_after="$su_access_permissions"
    fi
    
    cat <<EOF > "$JSON_FILE"
{
    "date": "$REPORT_TIMESTAMP",
    "control_family": ["SC-7"],
    "check_target": "Check if a specific group is configured to allow the use of the 'su' command.",
    "discussion": "Good: Usage of the 'su' command is restricted to a specific group. (※ Note: Restriction is not required if only the root account is used without general user accounts.)\nVulnerable: All users are allowed to use the 'su' command.",
    "check_content": "Restrict 'su' command usage for general users\nStep 1) Create a group (Request the group name to create; 'wheel' is commonly used)\nStep 2) Change the group ownership of the 'su' command to the authorized group\nStep 3) Change the permissions of the 'su' command (4750)\nStep 4) Add accounts that require 'su' access to the newly created group (Request accounts to add)\n※ For LINUX, configuration using PAM (Pluggable Authentication Module) is available.",
    "fix_text": "Step 1) Create a 'wheel' group (if the 'wheel' group does not exist)\nStep 2) Change the group ownership of the 'su' command\nStep 3) Change the permissions of the 'su' command\nStep 4) Add accounts authorized to use the 'su' command to the 'wheel' group\nAlternatively, manually edit the /etc/group file to add the necessary accounts.",
    "payload": {
        "severity": "low",
        "port": [],
        "service": [],
        "protocol": [],
        "threat": ["[Opportunistic Attacker](https://www.syteca.com/en/blog/opportunistic-insiders)", "Compromised Account"],
        "TTP": ["T1110.001", "T1548.001", "T1078.003"],
        "files_checked": $files_checked
    },
    "results": [
        {
            "phase": "detect",
            "status": "$detect_status",
            "BF_general_users_count": $BF_GENERAL_USERS_COUNT,
            "BF_su_owned_group": "$su_owned_group",
            "BF_su_access_permissions": "$su_access_permissions",
            "BF_required_permissions": "4750"
        },
        {
            "phase": "remediate",
            "status": "$remediate_status",
            "AF_su_owned_group": "$su_owned_group_after",
            "AF_su_access_permissions": "$su_access_permissions_after"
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