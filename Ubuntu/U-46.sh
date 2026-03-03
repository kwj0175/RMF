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
# KISA Security Check Script - U-46
# Set minimum length of password
# ==============================================================================
# 점검 코드
AUDIT_CODE="U-46"
# 수행된 스크립트 세션의 ID 스냅샷 (각 로그별 시작 시작과는 별개)
# 헤더, 백업 파일명, JSON 파일 생성 함수에서 적절히 포맷을 변환하여 사용.
SESSION_TIME=$(date "+%Y%m%d_%H%M%S")
# 점검 항목 설명(en)
AUDIT_DESCRIPTION="Set minimum length of password"

# 스크립트가 위치한 디렉터리(자동 정의)
DIR="$(cd "$(dirname "$0")" && pwd)"


# ==============================================================================
# [ Logging Package ]
# ==============================================================================
LOG_FILE="${DIR}/logs/U-46.log"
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
BACKUP_DIR="${DIR}/backup/U-46"        # 백업 디렉터리 경로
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
JSON_FILE="${DIR}/results/U-46.json"  # 보고용 JSON 파일 경로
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
# [ U-46 Specific Variables ]
# ==============================================================================
LOGIN_CONF_FILE="/etc/login.defs"
pass_min_len="N/A"

# 조치 후 상태
pass_min_len_after="N/A"
# ==============================================================================


# ==============================================================================
# [ Utilities ]
# ==============================================================================
# 최종적으로 적용되는 PASS_MIN_LEN 하나만 추출

get_pass_min_len() {
    # 본래 PASS_MIN_LEN 속성이 아예 없을 경우, 최소 길이 제한을 두지 않기 때문에 이를 나타내는 값으로 설정.
    local default_value="0"

    [ ! -f "$LOGIN_CONF_FILE" ] && echo "$default_value" && return

    local min_len=$(grep -E "^[[:space:]]*PASS_MIN_LEN[[:space:]]+" "$LOGIN_CONF_FILE" 2>/dev/null | \
                    awk '{print $2}' | tail -n 1 | grep -E '^[0-9]+$')
    echo "${min_len:-$default_value}"
}


# ==============================================================================
# [ Main ]
# ==============================================================================

detect() {
    print_header "$AUDIT_DESCRIPTION"
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    log_info "assessment file: $LOGIN_CONF_FILE"
    
    # 파일 체크 목록에 추가
    add_checked_file "$LOGIN_CONF_FILE"

    # 실제 진단 로직 구현부
    if [ ! -f "$LOGIN_CONF_FILE" ]; then
        log_error "File not found: $LOGIN_CONF_FILE"
        detect_status="ERROR"
        pass_min_len="N/A"
        return
    fi

    # 현재 PASS_MIN_LEN 값 확인
    pass_min_len=$(get_pass_min_len)
    
    log_info "Current PASS_MIN_LEN: $pass_min_len"

    # 8 미만인 경우 취약
    if [ "$pass_min_len" -lt 8 ]; then
        detect_status="FAIL"
        log_detected "Password minimum length ($pass_min_len) is less than 8"
    else
        detect_status="PASS"
        log_ok "Password minimum length ($pass_min_len) meets the requirement (>= 8)"
    fi

    print_line_with_text "Detect Result"
    if [[ "$detect_status" == "FAIL" ]]; then
        log_detected "Detect status: $detect_status"
        log_detected "Password minimum length = $pass_min_len"
    else
        log_ok "Detect status: $detect_status"
        log_ok "Password minimum length = $pass_min_len"
    fi
    print_line_with_text ""
}

remediate() {
    if [ "$MODE_REMEDIATION" != true ]; then
        log_info "Remediation mode disabled. Skipping remediation."
        remediate_status="SKIPPED"
        pass_min_len_after="$pass_min_len" # 미조치 시 발견된 값과 동기화
        return
    fi

    if [ "$detect_status" != "FAIL" ]; then
        log_info "Not vulnerable. Remediation skipped."
        remediate_status="PASS"
        pass_min_len_after="$pass_min_len"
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
        pass_min_len_after="$pass_min_len"
        return
    fi

    # 백업 및 조치 로직 구현부
    backup "$LOGIN_CONF_FILE"
    
    if [ "$backup_status" != "PASS" ]; then
        log_error "Backup failed. Remediation aborted."
        remediate_status="FAIL"
        pass_min_len_after="N/A"
        return
    fi

    # PASS_MIN_LEN 설정 조치
    # 기존 PASS_MIN_LEN 라인이 있는지 확인
    if grep -qE "^[[:space:]]*PASS_MIN_LEN[[:space:]]+" "$LOGIN_CONF_FILE" 2>/dev/null; then
        # 기존 라인이 있으면 수정
        ## 2026-2-10 15:20 ; 주석 고려하도록 업데이트
        sed -i '/^[[:space:]]*#/!s/^\([[:space:]]*PASS_MIN_LEN[[:space:]]\+\)[0-9]\+/\18/' "$LOGIN_CONF_FILE"
        if [ $? -eq 0 ]; then
            log_patched "Modified PASS_MIN_LEN to 8 in $LOGIN_CONF_FILE"
            remediate_status="PASS"
        else
            log_error "Failed to modify PASS_MIN_LEN in $LOGIN_CONF_FILE"
            remediate_status="FAIL"
        fi
    else
        # 기존 라인이 없으면 추가
        echo "PASS_MIN_LEN 8" >> "$LOGIN_CONF_FILE"
        if [ $? -eq 0 ]; then
            log_patched "Added PASS_MIN_LEN 8 to $LOGIN_CONF_FILE"
            remediate_status="PASS"
        else
            log_error "Failed to add PASS_MIN_LEN to $LOGIN_CONF_FILE"
            remediate_status="FAIL"
        fi
    fi

    # 조치 후 상태 확인
    pass_min_len_after=$(get_pass_min_len)
    log_info "Updated PASS_MIN_LEN: $pass_min_len_after"

    print_line_with_text "Remediate Result"
    if [[ "$remediate_status" == "FAIL" ]]; then
        log_detected "Remediate status: $remediate_status"
        log_detected "Password minimum length = $pass_min_len_after"
    else
        log_ok "Remediate status: $remediate_status"
        log_ok "Password minimum length = $pass_min_len_after"
    fi
    ## 여기까지 왔으면 백업은 반드시 성공함
    log_ok "Successfully Backed up $LOGIN_CONF_FILE"
    print_line_with_text ""

    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    # 백업 파일이 생성되었다면 경로 출력
    if [ "$backup_status" == "PASS" ]; then
        log_info "Backup: $BACKUP_DIR/$(basename "$LOGIN_CONF_FILE").${SESSION_TIME}.bak"
    fi
}

write_json() {
    local after_len="${pass_min_len_after:-$pass_min_len}"

    cat <<EOF > "$JSON_FILE"
{
  "date": "$REPORT_TIMESTAMP",
  "control_family": ["SC-7"],
  "check_target": "Verify that the minimum password length is set to at least 8 characters.",
  "discussion": "Good: The minimum password length is set to at least 8 characters.\\nVulnerable: The minimum password length is set to less than 8 characters.",
  "check_content": "Modify the password policy configuration file to set the minimum password length to at least 8 characters.",
  "fix_text": "Step 1) Open the '/etc/login.defs' file using the 'vi' editor.\\nStep 2) Modify or insert the entry as follows:\\n  (Before) PASS_MIN_LEN $pass_min_len\\n  (After) PASS_MIN_LEN 8 (Recommended: 8 or higher)",
  "payload": {
    "severity": "medium",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": ["Credential Stuffing"],
    "TTP": ["T1110.001", "T1110.003", "T1078"],
    "files_checked": $files_checked
  },
  "results": [
    {
      "phase": "detect",
      "status": "$detect_status",
      "min_password_length": "$pass_min_len"
    },
    {
      "phase": "remediate",
      "status": "$remediate_status",
      "min_password_length": "$after_len"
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