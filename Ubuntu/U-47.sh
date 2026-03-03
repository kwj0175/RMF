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
# KISA Security Check Script - U-47
# Maximum Password Age
# ==============================================================================
# 점검 코드
AUDIT_CODE="U-47"
# 수행된 스크립트 세션의 ID 스냅샷 (각 로그별 시작 시작과는 별개)
# 헤더, 백업 파일명, JSON 파일 생성 함수에서 적절히 포맷을 변환하여 사용.
SESSION_TIME=$(date "+%Y%m%d_%H%M%S")
# 점검 항목 설명(en)
AUDIT_DESCRIPTION="Maximum Password Age"

# 스크립트가 위치한 디렉터리(자동 정의)
DIR="$(cd "$(dirname "$0")" && pwd)"


# ==============================================================================
# [ Logging Package ]
# ==============================================================================
LOG_FILE="${DIR}/logs/U-47.log"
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
BACKUP_DIR="${DIR}/backup/U-47"        # 백업 디렉터리 경로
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
JSON_FILE="${DIR}/results/U-47.json"  # 보고용 JSON 파일 경로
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
# [ U-47 Specific Variables ]
# ==============================================================================
LOGIN_CONF_FILE="/etc/login.defs"
declare -i MAX_PASS_AGE_THRESHOLD=90
max_pass_age="N/A"

# 조치 후 상태
max_pass_age_after="N/A"
# ==============================================================================


# ==============================================================================
# [ Utilities ]
# ==============================================================================

# 최종적으로 적용되는 PASS_MAX_DAYS 하나만 추출
get_pass_max_days() {
    # 설정값 생략 시 컴파일 타임 기본값
    local default_value="99999"

    [ ! -f "$LOGIN_CONF_FILE" ] && echo "$default_value" && return

    local max_days=$(grep -E "^[[:space:]]*PASS_MAX_DAYS[[:space:]]+" "$LOGIN_CONF_FILE" 2>/dev/null | \
                    awk '{print $2}' | tail -n 1 | grep -E '^[0-9]+$')
    echo "${max_days:-$default_value}"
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
        max_pass_age="N/A"
        return
    fi

    # 현재 PASS_MAX_DAYS 값 확인
    max_pass_age=$(get_pass_max_days)
    
    log_info "Current PASS_MAX_DAYS: $max_pass_age"

    # 8 미만인 경우 취약
    if [ $max_pass_age -gt $MAX_PASS_AGE_THRESHOLD ]; then
        detect_status="FAIL"
        log_detected "Maximum Password Age ($max_pass_age) is greater than $MAX_PASS_AGE_THRESHOLD"
    else
        detect_status="PASS"
        log_ok "Maximum Password Age ($max_pass_age) meets the requirement (<= $MAX_PASS_AGE_THRESHOLD)"
    fi

    print_line_with_text "Detect Result"
    if [[ "$detect_status" == "FAIL" ]]; then
        log_detected "Detect status: $detect_status"
        log_detected "Maximum Password Age = $max_pass_age"
    else
        log_ok "Detect status: $detect_status"
        log_ok "Maximum Password Age = $max_pass_age"
    fi
    print_line_with_text ""
}

remediate() {
    if [ "$MODE_REMEDIATION" != true ]; then
        log_info "Remediation mode disabled. Skipping remediation."
        remediate_status="SKIPPED"
        max_pass_age_after="$max_pass_age" # 미조치 시 발견된 값과 동기화
        return
    fi

    if [ "$detect_status" != "FAIL" ]; then
        log_info "Not vulnerable. Remediation skipped."
        remediate_status="PASS"
        max_pass_age_after="$max_pass_age"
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
        max_pass_age_after="$max_pass_age"
        return
    fi

    # 백업 및 조치 로직 구현부
    backup "$LOGIN_CONF_FILE"
    
    if [ "$backup_status" != "PASS" ]; then
        log_error "Backup failed. Remediation aborted."
        remediate_status="FAIL"
        max_pass_age_after="N/A"
        return
    fi

    # PASS_MAX_DAYS 조치
    # 기존에 있는지 확인
    if grep -qE "^[[:space:]]*PASS_MAX_DAYS[[:space:]]+" "$LOGIN_CONF_FILE" 2>/dev/null; then
        # 기존 라인이 있으면 수정
        sed -i "/^[[:space:]]*#/!s/^\([[:space:]]*PASS_MAX_DAYS[[:space:]]\+\)[0-9]\+/\1${MAX_PASS_AGE_THRESHOLD}/" "$LOGIN_CONF_FILE"
        if [ $? -eq 0 ]; then
            log_patched "Modified PASS_MAX_DAYS to $MAX_PASS_AGE_THRESHOLD in $LOGIN_CONF_FILE"
            remediate_status="PASS"
        else
            log_error "Failed to modify PASS_MAX_DAYS in $LOGIN_CONF_FILE"
            remediate_status="FAIL"
        fi
    else
        # 기존 라인이 없으면 추가
        echo "PASS_MAX_DAYS $MAX_PASS_AGE_THRESHOLD" >> "$LOGIN_CONF_FILE"
        if [ $? -eq 0 ]; then
            log_patched "Added PASS_MAX_DAYS $MAX_PASS_AGE_THRESHOLD to $LOGIN_CONF_FILE"
            remediate_status="PASS"
        else
            log_error "Failed to add PASS_MAX_DAYS to $LOGIN_CONF_FILE"
            remediate_status="FAIL"
        fi
    fi

    # 조치 후 상태 확인
    max_pass_age_after=$(get_pass_max_days)
    log_info "Updated PASS_MAX_DAYS: $max_pass_age_after"

    print_line_with_text "Remediate Result"
    if [[ "$remediate_status" == "FAIL" ]]; then
        log_detected "Remediate status: $remediate_status"
        log_detected "Maximum Password Age = $max_pass_age_after"
    else
        log_ok "Remediate status: $remediate_status"
        log_ok "Maximum Password Age = $max_pass_age_after"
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
    local after_age="${max_pass_age_after:-$max_pass_age}"

    cat <<EOF > "$JSON_FILE"
{
  "date": "$REPORT_TIMESTAMP",
  "control_family": ["SC-7", "SI-4"],
  "check_target": "Verify that the Maximum password age is set to 90 days or less in the system policy",
  "discussion": "Good: Maximum password age is set to 90 days (12 weeks) or less.\\nVulnerable: Maximum password age is not set to 90 days (12 weeks) or less (>90).",
  "check_content": "Modify the password policy configuration file to set the maximum password age to 90 days (12 weeks)",
  "fix_text": "Step 1) Open the '/etc/login.defs' file using the vi editor\\nStep 2) Modify or insert the entry as follows:\\n\\t(Before) PASS_MAX_DAYS 99999\\n\\t(After) PASS_MAX_DAYS 90",
  "payload": {
    "severity": "medium",
    "port": [],
    "service": [],
    "protocol": [],
    "threat": ["Credential Persistence", "Extended Brute Force Time", "Offline Cracking Feasibility"],
    "TTP": ["T1078", "T1110", "T1555"],
    "files_checked": $files_checked
  },
  "results": [
    {
      "phase": "detect",
      "status": "$detect_status",
      "max_password_age": "$max_pass_age"
    },
    {
      "phase": "remediate",
      "status": "$remediate_status",
      "max_password_age": "$after_age"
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