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
# KISA Security Check Script - U-41
# Separation of Web Service Areas (DocumentRoot Check)
# ==============================================================================
AUDIT_CODE="U-41"
SESSION_TIME=$(date "+%Y%m%d_%H%M%S")
AUDIT_DESCRIPTION="Separation of Web Service Areas"
DIR="$(cd "$(dirname "$0")" && pwd)"


# ==============================================================================
# [ Logging Package ]
# ==============================================================================
LOG_FILE="${DIR}/logs/U-41.log"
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
    msg="$(printf '%s' "$msg" | sed 's/\x1B\[[0-9;]*[mK]//g')"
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

    print_line_with_text
    echo -e "${WHITE}${padding}${title}${NC}"
    log_file "${padding}${title}"
    print_line_with_text
}
# ==============================================================================


# ==============================================================================
# [초기 설정]
# ==============================================================================

detect_status="N/A"
remediate_status="PASS"

BACKUP_DIR="${DIR}/backup/U-41"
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

JSON_FILE="${DIR}/results/U-41.json"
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

# U-41 전용 함수들

# 경로가 취약한지 검사
is_path_vulnerable() {
    local check_path="$1"
    
    if [ -z "$check_path" ]; then
        return 1
    fi

    # 기본 위험 경로 검사 (가이드 명시 경로만 정확히 매칭)
    local default_paths=(
        "/var/www/html" "/var/www"
        "/usr/local/apache/htdocs" "/usr/local/apache2/htdocs"
    )
    for d_path in "${default_paths[@]}"; do
        if [[ "${check_path%/}" == "${d_path%/}" ]]; then
            return 0  # 취약함
        fi
    done

    # 시스템 디렉터리 검사
    local system_dirs=(
        "/etc" "/bin" "/sbin" "/usr/bin" "/usr/sbin" 
        "/lib" "/lib64" "/boot" "/root" "/sys" "/proc" "/dev"
    )
    for s_path in "${system_dirs[@]}"; do
        if [[ "$check_path" == "$s_path"* ]]; then
            return 0  # 취약함
        fi
    done

    return 1  # 안전함
}

# 새 경로의 안전성 검사
check_path_safety() {
    local check_path="$1"
    
    if [ -z "$check_path" ]; then return 1; fi

    if [[ "$check_path" != /* ]]; then
        log_error "Invalid path format detected: '$check_path'. Expected an absolute path."
        return 1
    fi

    local dangerous_paths=(
        "/var/www/html" "/var/www"
        "/usr/local/apache/htdocs" "/usr/local/apache2/htdocs"
    )
    for d_path in "${dangerous_paths[@]}"; do
        if [[ "${check_path%/}" == "${d_path%/}" ]]; then
            log_error "Path '$check_path' is a default dangerous path."
            return 1
        fi
    done

    local system_dirs=(
        "/etc" "/bin" "/sbin" "/usr/bin" "/usr/sbin" 
        "/lib" "/lib64" "/boot" "/root" "/sys" "/proc" "/dev"
    )
    for s_path in "${system_dirs[@]}"; do
        if [[ "$check_path" == "$s_path"* ]]; then
            log_error "Path '$check_path' is inside system critical directory '$s_path'."
            return 1
        fi
    done

    return 0
}

# VirtualHost 내부에 DocumentRoot가 있는지 검증
validate_vhost_structure() {
    local conf_file="$1"
    local docroot="$2"
    
    # VirtualHost 블록 추출
    local vhost_content=$(sed -n '/<VirtualHost/,/<\/VirtualHost>/p' "$conf_file")
    
    if [ -z "$vhost_content" ]; then
        log_error "No VirtualHost block found in $conf_file"
        return 1
    fi
    
    # VirtualHost 블록 내부에 DocumentRoot가 있는지 확인
    if echo "$vhost_content" | grep -q "DocumentRoot"; then
        return 0
    else
        log_error "DocumentRoot found outside VirtualHost block in $conf_file"
        return 1
    fi
}

# Apache 실제 활성 설정 파일 찾기 (sites-enabled + sites-available)
get_all_active_config_files() {
    local -a result=()
    
    # 1. sites-enabled 디렉토리에서 활성화된 설정 찾기
    while IFS= read -r file; do
        if [ -L "$file" ]; then
            local real_path=$(readlink -f "$file")
            if [ -f "$real_path" ]; then
                result+=("$real_path")
            fi
        elif [ -f "$file" ]; then
            result+=("$file")
        fi
    done < <(find /etc/apache2/sites-enabled/ -name "*.conf" 2>/dev/null)
    
    # 2. sites-available도 검색 (심볼릭 링크가 깨진 경우 대비)
    if [ ${#result[@]} -eq 0 ]; then
        while IFS= read -r file; do
            if [ -f "$file" ]; then
                result+=("$file")
            fi
        done < <(find /etc/apache2/sites-available/ -name "*.conf" 2>/dev/null)
    fi
    
    # 배열이 비어있으면 아무것도 출력하지 않음
    if [ ${#result[@]} -gt 0 ]; then
        printf '%s\n' "${result[@]}" | sort -u
    fi
}

# Main apache2.conf 파일 찾기
get_main_config_file() {
    local server_root=$(apache2ctl -V 2>/dev/null | grep "HTTPD_ROOT" | cut -d'"' -f2)
    local server_config=$(apache2ctl -V 2>/dev/null | grep "SERVER_CONFIG_FILE" | cut -d'"' -f2)
    
    if [ -n "$server_root" ] && [ -n "$server_config" ]; then
        local full_path="${server_root}/${server_config}"
        if [ -f "$full_path" ]; then
            echo "$full_path"
            return 0
        fi
    fi
    
    # Fallback to common paths
    for conf_path in /etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf; do
        if [ -f "$conf_path" ]; then
            echo "$conf_path"
            return 0
        fi
    done
    
    return 1
}

# DocumentRoot와 설정 파일 매핑 생성
build_docroot_config_map() {
    declare -gA DOCROOT_CONFIG_MAP
    
    # VirtualHost DocumentRoot 매핑
    while IFS= read -r conf_file; do
        # VirtualHost 블록 추출
        local vhost_block=$(sed -n '/<VirtualHost/,/<\/VirtualHost>/p' "$conf_file")
        
        # VirtualHost 블록 내의 DocumentRoot 추출
        local vhost_docroots=$(echo "$vhost_block" | grep "^[^#]*DocumentRoot" | awk '{for(i=2;i<=NF;i++) print $i}' | tr -d '"')
        
        while IFS= read -r docroot; do
            [ -z "$docroot" ] && continue
            DOCROOT_CONFIG_MAP["$docroot"]="$conf_file"
        done <<< "$vhost_docroots"
    done < <(get_all_active_config_files)
    
    # Main DocumentRoot 매핑 (apache2.conf의 전역 설정)
    local main_conf=$(get_main_config_file)
    if [ -n "$main_conf" ] && [ -f "$main_conf" ]; then
        # VirtualHost 블록 밖의 DocumentRoot 찾기
        local global_docroot=$(grep -v "^#" "$main_conf" | sed '/<VirtualHost/,/<\/VirtualHost>/d' | grep "^[[:space:]]*DocumentRoot" | awk '{for(i=2;i<=NF;i++) print $i}' | tr -d '"' | head -1)
        
        if [ -n "$global_docroot" ]; then
            DOCROOT_CONFIG_MAP["$global_docroot"]="$main_conf"
        fi
    fi
}

# 전역 설정 파일에서 특정 DocumentRoot에 매칭되는 Directory 블록 추출
extract_directory_block_for_docroot() {
    local conf_file="$1"
    local docroot="$2"
    
    # VirtualHost 블록 밖의 내용만 추출
    local global_content=$(grep -v "^#" "$conf_file" | sed '/<VirtualHost/,/<\/VirtualHost>/d')
    
    # DocumentRoot에 대한 Directory 블록 찾기
    local in_directory=0
    local found_directory=0
    local directory_content=""
    local current_dir_path=""
    
    while IFS= read -r line; do
        # Directory 블록 시작
        if [[ "$line" =~ \<Directory[[:space:]]+ ]]; then
            in_directory=1
            current_dir_path=$(echo "$line" | grep -oP '<Directory\s+\K[^\s>]+' | tr -d '"')
            directory_content="$line"$'\n'
            
            # 정확히 매칭되는 경로인지 확인
            if [[ "${current_dir_path%/}" == "${docroot%/}" ]]; then
                found_directory=1
            fi
        elif [[ "$line" =~ \</Directory\> ]]; then
            directory_content="${directory_content}${line}"
            
            # 매칭되는 Directory 블록을 찾았으면 반환
            if [ $found_directory -eq 1 ]; then
                echo "$directory_content"
                return 0
            fi
            
            # 초기화
            in_directory=0
            found_directory=0
            directory_content=""
            current_dir_path=""
        elif [ $in_directory -eq 1 ]; then
            directory_content="${directory_content}${line}"$'\n'
        fi
    done <<< "$global_content"
    
    return 1  # Directory 블록을 찾지 못함
}

# Main apache2.conf의 전역 DocumentRoot 변경 (Directory 블록 포함)
apply_main_docroot_change() {
    local old_root="$1"
    local new_root="$2"
    local conf_file="$3"
    
    # 설정 파일 검증
    if [[ "$conf_file" == *backup* ]] || [[ "$conf_file" == *.bak* ]]; then
        log_error "Configuration file is a backup file: $conf_file"
        return 1
    fi
    
    if [ ! -f "$conf_file" ]; then
        log_error "Configuration file not found: $conf_file"
        return 1
    fi
    
    # 백업
    backup "$conf_file"
    if [ "$backup_status" != "PASS" ]; then
        log_error "Backup failed for $conf_file."
        return 1
    fi
    
    # 새 경로 생성
    if [ ! -d "$new_root" ]; then
        mkdir -p "$new_root" 2>/dev/null
        if [ $? -ne 0 ]; then
            log_error "Failed to create directory: $new_root"
            return 1
        fi
        chown www-data:www-data "$new_root" 2>/dev/null
        chmod 755 "$new_root"
        log_info "Created directory: $new_root"
    fi
    
    # 설정 파일에 전역 DocumentRoot가 있는지 확인
    local docroot_exists_in_config=false
    local existing_docroot=$(grep -v "^[[:space:]]*#" "$conf_file" | sed '/<VirtualHost/,/<\/VirtualHost>/d' | grep "^[[:space:]]*DocumentRoot" | head -1)
    
    if [ -n "$existing_docroot" ]; then
        docroot_exists_in_config=true
        log_info "Found existing global DocumentRoot in config file"
    else
        log_info "No global DocumentRoot directive found in config file"
        log_info "Will add new DocumentRoot directive"
    fi
    
    # 기존 Directory 블록 추출 (있는 경우)
    local old_directory_block=""
    old_directory_block=$(extract_directory_block_for_docroot "$conf_file" "$old_root")
    local has_old_directory=$?
    
    if [ $has_old_directory -eq 0 ]; then
        log_info "Found existing Directory block for old DocumentRoot"
    else
        log_info "No existing Directory block found for old DocumentRoot"
    fi
    
    # sed 특수문자 이스케이프
    local safe_old=$(printf '%s\n' "$old_root" | sed 's/[[\.*^$/]/\\&/g')
    local safe_new=$(printf '%s\n' "$new_root" | sed 's/[&/\]/\\&/g')
    
    # Case 1: DocumentRoot가 설정 파일에 있는 경우 - 기존 로직 사용
    if [ "$docroot_exists_in_config" = true ]; then
        # Step 1: DocumentRoot와 기존 Directory 블록 경로 변경
        local tmp_file="${conf_file}.tmp.$$"
        local in_vhost=0
        local in_target_directory=0
        local current_dir_path=""
        
        while IFS= read -r line; do
            if [[ "$line" =~ \<VirtualHost ]]; then
                in_vhost=1
                echo "$line"
            elif [[ "$line" =~ \</VirtualHost\> ]]; then
                in_vhost=0
                echo "$line"
            elif [ $in_vhost -eq 0 ]; then
                # VirtualHost 밖의 전역 설정 처리
                
                # Directory 블록 시작 확인
                if [[ "$line" =~ \<Directory[[:space:]]+ ]]; then
                    current_dir_path=$(echo "$line" | grep -oP '<Directory\s+\K[^\s>]+' | tr -d '"')
                    
                    # 정확히 old_root와 매칭되는 Directory 블록인지 확인
                    if [[ "${current_dir_path%/}" == "${old_root%/}" ]]; then
                        in_target_directory=1
                        # Directory 블록 경로 변경
                        echo "$line" | sed "s|<Directory[[:space:]]\+[\"']*${safe_old}[\"']*|<Directory \"${safe_new}\"|"
                    else
                        echo "$line"
                    fi
                elif [[ "$line" =~ \</Directory\> ]]; then
                    echo "$line"
                    if [ $in_target_directory -eq 1 ]; then
                        in_target_directory=0
                    fi
                elif [[ "$line" =~ ^[[:space:]]*DocumentRoot.*$old_root ]] && [[ ! "$line" =~ ^[[:space:]]*# ]]; then
                    # 전역 DocumentRoot 치환
                    echo "$line" | sed "s|DocumentRoot[[:space:]]\+[\"']*${safe_old}[\"']*|DocumentRoot \"${safe_new}\"|"
                else
                    echo "$line"
                fi
            else
                echo "$line"
            fi
        done < "$conf_file" > "$tmp_file"
        
        if [ ! -f "$tmp_file" ]; then
            log_error "Failed to create temporary file"
            return 1
        fi
        
        mv "$tmp_file" "$conf_file"
    else
        # Case 2: DocumentRoot가 설정 파일에 없는 경우 - 새로 추가
        log_info "Adding new global DocumentRoot directive to config file"
        
        local tmp_file="${conf_file}.tmp.$$"
        local added=false
        
        # ServerRoot나 다른 전역 설정 다음에 DocumentRoot 추가
        # 또는 파일 끝에 추가
        while IFS= read -r line; do
            echo "$line"
            
            # ServerRoot 다음 라인에 추가하는 것이 좋음
            if [[ "$line" =~ ^[[:space:]]*ServerRoot ]] && [ "$added" = false ]; then
                cat <<EOF

# Global DocumentRoot (added by U-41 security remediation)
DocumentRoot "$new_root"
EOF
                added=true
            fi
        done < "$conf_file" > "$tmp_file"
        
        # ServerRoot를 못 찾았다면 파일 끝에 추가
        if [ "$added" = false ]; then
            cat <<EOF >> "$tmp_file"

# Global DocumentRoot (added by U-41 security remediation)
DocumentRoot "$new_root"
EOF
        fi
        
        if [ ! -f "$tmp_file" ]; then
            log_error "Failed to create temporary file"
            return 1
        fi
        
        mv "$tmp_file" "$conf_file"
    fi
    
    # Step 2: Directory 블록이 없었다면 추가
    if [ $has_old_directory -ne 0 ]; then
        log_info "Adding new Directory block for $new_root"
        
        # DocumentRoot 라인을 찾아서 그 아래에 Directory 블록 추가
        local tmp_file2="${conf_file}.tmp2.$$"
        local in_vhost=0
        local directory_added=0
        
        while IFS= read -r line; do
            echo "$line"
            
            if [[ "$line" =~ \<VirtualHost ]]; then
                in_vhost=1
            elif [[ "$line" =~ \</VirtualHost\> ]]; then
                in_vhost=0
            elif [ $in_vhost -eq 0 ] && [ $directory_added -eq 0 ]; then
                # 전역 DocumentRoot 라인 다음에 Directory 블록 추가
                if [[ "$line" =~ ^[[:space:]]*DocumentRoot.*$new_root ]] && [[ ! "$line" =~ ^[[:space:]]*# ]]; then
                    cat <<EOF

<Directory "$new_root">
    Options Indexes FollowSymLinks
    AllowOverride None
    Require all granted
</Directory>
EOF
                    directory_added=1
                    log_info "Directory block added after DocumentRoot directive"
                fi
            fi
        done < "$conf_file" > "$tmp_file2"
        
        if [ -f "$tmp_file2" ]; then
            mv "$tmp_file2" "$conf_file"
        fi
    fi
    
    # 변경 확인
    local global_check=$(grep -v "^#" "$conf_file" | sed '/<VirtualHost/,/<\/VirtualHost>/d')
    
    # DocumentRoot 확인
    if ! echo "$global_check" | grep "DocumentRoot" | grep -q "${new_root}"; then
        log_error "Verification failed: Global DocumentRoot not updated"
        return 1
    fi
    
    # Directory 블록 확인
    if ! echo "$global_check" | grep "<Directory" | grep -q "${new_root}"; then
        log_error "Verification failed: No Directory block for new DocumentRoot"
        return 1
    fi
    
    # 이전 경로가 남아있지 않은지 확인 (DocumentRoot가 원래 있었던 경우만)
    if [ "$docroot_exists_in_config" = true ]; then
        if echo "$global_check" | grep "DocumentRoot" | grep -q "${old_root}"; then
            log_error "Old global DocumentRoot still exists after modification"
            return 1
        fi
        
        if echo "$global_check" | grep "<Directory" | grep -q "\"${old_root}\""; then
            log_error "Old Directory block still exists after modification"
            return 1
        fi
    fi
    
    log_info "Configuration updated: $old_root -> $new_root in $conf_file (Global)"
    log_ok "Directory block successfully configured for $new_root"
    return 0
}

# VirtualHost DocumentRoot 변경 적용 (Directory 블록 포함)
apply_docroot_change() {
    local old_root="$1"
    local new_root="$2"
    local conf_file="$3"
    
    # 설정 파일 검증
    if [[ "$conf_file" == *backup* ]] || [[ "$conf_file" == *.bak* ]]; then
        log_error "Configuration file is a backup file: $conf_file"
        return 1
    fi
    
    if [ ! -f "$conf_file" ]; then
        log_error "Configuration file not found: $conf_file"
        return 1
    fi
    
    # VirtualHost 구조 검증
    if ! validate_vhost_structure "$conf_file" "$old_root"; then
        log_error "Invalid VirtualHost structure in $conf_file"
        log_info "DocumentRoot must be inside <VirtualHost> block"
        return 1
    fi
    
    # 백업
    backup "$conf_file"
    if [ "$backup_status" != "PASS" ]; then
        log_error "Backup failed for $conf_file."
        return 1
    fi
    
    # 새 경로 생성
    if [ ! -d "$new_root" ]; then
        mkdir -p "$new_root" 2>/dev/null
        if [ $? -ne 0 ]; then
            log_error "Failed to create directory: $new_root"
            return 1
        fi
        chown www-data:www-data "$new_root" 2>/dev/null
        chmod 755 "$new_root"
        log_info "Created directory: $new_root"
    fi
    
    # sed 특수문자 이스케이프
    local safe_old=$(printf '%s\n' "$old_root" | sed 's/[[\.*^$/]/\\&/g')
    local safe_new=$(printf '%s\n' "$new_root" | sed 's/[&/\]/\\&/g')
    
    # VirtualHost 블록 내부의 DocumentRoot와 Directory 블록 모두 변경
    local tmp_file="${conf_file}.tmp.$$"
    local in_vhost=0
    
    while IFS= read -r line; do
        if [[ "$line" =~ \<VirtualHost ]]; then
            in_vhost=1
            echo "$line"
        elif [[ "$line" =~ \</VirtualHost\> ]]; then
            in_vhost=0
            echo "$line"
        elif [ $in_vhost -eq 1 ]; then
            # VirtualHost 내부 처리
            if [[ "$line" =~ DocumentRoot.*$old_root ]]; then
                # DocumentRoot 라인 치환
                echo "$line" | sed "s|DocumentRoot[[:space:]]\+[\"']*${safe_old}[\"']*|DocumentRoot \"${safe_new}\"|"
            elif [[ "$line" =~ \<Directory.*$old_root ]]; then
                # Directory 블록 시작 태그 치환
                echo "$line" | sed "s|<Directory[[:space:]]\+[\"']*${safe_old}[\"']*|<Directory \"${safe_new}\"|"
            else
                echo "$line"
            fi
        else
            echo "$line"
        fi
    done < "$conf_file" > "$tmp_file"
    
    if [ -f "$tmp_file" ]; then
        mv "$tmp_file" "$conf_file"
    else
        log_error "Failed to modify configuration file: $conf_file"
        return 1
    fi
    
    # 변경 확인
    local vhost_block=$(sed -n '/<VirtualHost/,/<\/VirtualHost>/p' "$conf_file")
    
    # DocumentRoot 확인
    if ! echo "$vhost_block" | grep -q "DocumentRoot.*${new_root}"; then
        log_error "Verification failed: DocumentRoot not updated in VirtualHost block"
        return 1
    fi
    
    # Directory 블록 확인
    if ! echo "$vhost_block" | grep -q "<Directory.*${new_root}"; then
        log_error "WARNING: No Directory block found for new DocumentRoot: $new_root"
        log_error "This may cause 403 Forbidden errors!"
        
        # Directory 블록이 없으면 자동 추가 시도
        log_info "Attempting to add default Directory block..."
        if add_directory_block "$new_root" "$conf_file"; then
            log_ok "Directory block added successfully"
        else
            log_error "Failed to add Directory block automatically"
            return 1
        fi
    fi
    
    # 이전 경로가 VirtualHost 블록에 남아있지 않은지 확인
    if echo "$vhost_block" | grep "^[^#]*DocumentRoot" | grep -q "${old_root}"; then
        log_error "Old DocumentRoot still exists in VirtualHost block after modification"
        return 1
    fi
    
    if echo "$vhost_block" | grep "<Directory" | grep -q "${old_root}"; then
        log_error "Old Directory block still exists in VirtualHost block after modification"
        return 1
    fi
    
    log_info "Configuration updated: $old_root -> $new_root in $conf_file"
    log_ok "Directory block successfully configured for $new_root"
    return 0
}

# Directory 블록이 없을 경우 자동 추가 (VirtualHost용)
add_directory_block() {
    local new_root="$1"
    local conf_file="$2"
    
    # 백업 파일 확인
    if [[ "$conf_file" == *backup* ]] || [[ "$conf_file" == *.bak* ]]; then
        log_error "Cannot modify backup file: $conf_file"
        return 1
    fi
    
    # VirtualHost 블록에 Directory 블록이 있는지 재확인
    local vhost_block=$(sed -n '/<VirtualHost/,/<\/VirtualHost>/p' "$conf_file")
    if echo "$vhost_block" | grep -q "<Directory.*${new_root}"; then
        log_info "Directory block already exists for $new_root"
        return 0
    fi
    
    # 임시 파일 생성
    local tmp_file="${conf_file}.tmp.add_dir.$$"
    local in_vhost=0
    local directory_added=false
    
    while IFS= read -r line; do
        echo "$line"
        
        if [[ "$line" =~ \<VirtualHost ]]; then
            in_vhost=1
        elif [[ "$line" =~ \</VirtualHost\> ]]; then
            # VirtualHost 종료 태그 직전에 Directory 블록 삽입
            if [ $in_vhost -eq 1 ] && [ "$directory_added" = false ]; then
                cat <<EOF
    <Directory "$new_root">
        Options Indexes FollowSymLinks
        AllowOverride None
        Require all granted
    </Directory>
EOF
                directory_added=true
                log_info "Directory block inserted for $new_root"
            fi
            in_vhost=0
        fi
    done < "$conf_file" > "$tmp_file"
    
    if [ -f "$tmp_file" ]; then
        mv "$tmp_file" "$conf_file"
        return 0
    else
        log_error "Failed to add Directory block"
        return 1
    fi
}

# Apache 재시작
restart_apache_safely() {
    log_info "Testing Apache configuration..."
    
    local test_output=$(apache2ctl configtest 2>&1)
    if ! echo "$test_output" | grep -q "Syntax OK"; then
        log_error "Apache configuration test failed:"
        log_error "$test_output"
        return 1
    fi
    
    log_info "Configuration test passed. Performing full restart..."
    
    systemctl stop apache2 2>/dev/null
    sleep 2
    
    if pgrep apache2 > /dev/null 2>&1; then
        log_info "Terminating remaining Apache processes..."
        pkill -9 apache2 2>/dev/null
        sleep 1
    fi
    
    if systemctl start apache2 2>/dev/null; then
        sleep 3
        
        if systemctl is-active --quiet apache2; then
            log_ok "Apache service restarted successfully"
            
            log_info "Verifying applied configuration..."
            local verification=$(apache2ctl -S 2>&1)
            
            # Main DocumentRoot 확인
            local main_docroot=$(echo "$verification" | grep "Main DocumentRoot" | awk '{print $NF}' | tr -d '"')
            log_info "Main DocumentRoot: $main_docroot"
            
            # VirtualHost DocumentRoot 확인
            local vhost_info=$(echo "$verification" | grep -A5 "VirtualHost configuration")
            log_info "VirtualHost configuration loaded"
            
            # 이전 취약 경로가 실제 DocumentRoot로 남아있는지 확인
            # VirtualHost 설정 파일의 DocumentRoot만 추출
            local current_vhost_docroots=$(grep -r "^[^#]*DocumentRoot" /etc/apache2/sites-enabled/ 2>/dev/null | awk '{for(i=2;i<=NF;i++) print $i}' | tr -d '"' | sort -u)
            
            # apache2.conf의 전역 DocumentRoot 추출
            local main_conf=$(get_main_config_file)
            if [ -n "$main_conf" ] && [ -f "$main_conf" ]; then
                local global_docroot=$(grep -v "^#" "$main_conf" | sed '/<VirtualHost/,/<\/VirtualHost>/d' | grep "^[[:space:]]*DocumentRoot" | awk '{for(i=2;i<=NF;i++) print $i}' | tr -d '"' | head -1)
                if [ -n "$global_docroot" ]; then
                    current_vhost_docroots="${current_vhost_docroots}"$'\n'"${global_docroot}"
                fi
            fi
            
            local found_old_root=false
            for old_root in "${VULNERABLE_ROOTS[@]}"; do
                if echo "$current_vhost_docroots" | grep -qx "$old_root"; then
                    log_error "WARNING: Old DocumentRoot '$old_root' still exists in configuration"
                    log_error "Please check configuration files manually"
                    found_old_root=true
                fi
            done
            
            if [ "$found_old_root" = false ]; then
                log_ok "All vulnerable DocumentRoots have been successfully updated"
            fi
            
            # Directory 블록 검증
            log_info "Verifying Directory blocks..."
            local all_configs=$(get_all_active_config_files)
            if [ -n "$main_conf" ]; then
                all_configs="${all_configs}"$'\n'"${main_conf}"
            fi
            
            local missing_directory=false
            while IFS= read -r check_conf; do
                [ -z "$check_conf" ] || [ ! -f "$check_conf" ] && continue
                
                local docroots=$(grep -v "^#" "$check_conf" | grep "DocumentRoot" | awk '{for(i=2;i<=NF;i++) print $i}' | tr -d '"')
                while IFS= read -r docroot; do
                    [ -z "$docroot" ] && continue
                    
                    if ! grep -q "<Directory.*${docroot}" "$check_conf"; then
                        log_error "WARNING: No Directory block for DocumentRoot '$docroot' in $check_conf"
                        missing_directory=true
                    fi
                done <<< "$docroots"
            done <<< "$all_configs"
            
            if [ "$missing_directory" = false ]; then
                log_ok "All DocumentRoots have corresponding Directory blocks"
            fi
            
            return 0
        else
            log_error "Apache failed to start after restart"
            return 1
        fi
    else
        log_error "Failed to start Apache"
        return 1
    fi
}

declare -a VULNERABLE_ROOTS
declare -a VULNERABLE_CONFIGS
declare -a VULNERABLE_TYPES
declare -A DOCROOT_CONFIG_MAP

# ==============================================================================


# ==============================================================================
# [ Arguments ]
# ==============================================================================

MODE_REMEDIATION=false
MODE_AUTO_CONFIRM=false
MODE_NO_REMEDIATE=false
CONFIG_FILE_PATH=""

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
            echo ""
            echo "Options:"
            echo "  -c, --config FILE   Load remediation paths from configuration file"
            echo "  -f, --fix           Enable remediation mode"
            echo "  -y, --yes           Auto-confirm all prompts"
            echo "  -n, --no            Skip remediation (detect only)"
            echo "  -h, --help          Display this help message"
            exit 0
            ;;
        *)
            log_error "Unknown option: $1"
            echo "Use -h for help."
            ;;
    esac
done

declare -a TARGET_PATHS=()

if [[ -n "$CONFIG_FILE_PATH" ]]; then
    if [[ ! -r "$CONFIG_FILE_PATH" ]]; then
        log_error "Configuration file specified but not found: $CONFIG_FILE_PATH"
        exit 1
    fi
    source "$CONFIG_FILE_PATH"
    
    if [ ${#TARGET_PATHS[@]} -eq 0 ]; then
        log_error "Configuration file loaded but TARGET_PATHS array is empty or not defined"
        exit 1
    fi
    
    log_info "Loaded ${#TARGET_PATHS[@]} target path(s) from configuration"
else
    TARGET_PATHS=("/www")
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
# [ Main ]
# ==============================================================================

detect() {
    print_header "$AUDIT_DESCRIPTION"
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    
    if ! command -v apache2ctl &> /dev/null; then
        log_info "Apache2 service not found."
        detect_status="PASS"
        print_line_with_text "Detect Result"
        log_ok "Detect status: PASS (Apache2 not installed)"
        return 0
    fi

    build_docroot_config_map
    
    local -a all_roots_array=()
    local config_count=0
    
    # 1. apache2.conf의 전역 DocumentRoot 확인
    log_info "Checking global DocumentRoot in apache2.conf..."
    local main_conf=$(get_main_config_file)
    local global_docroot=""
    local global_docroot_exists_in_config=false
    
    if [ -n "$main_conf" ] && [ -f "$main_conf" ]; then
        add_checked_file "$main_conf"
        log_info "Main config file: $main_conf"
        
        # VirtualHost 블록 밖의 DocumentRoot 찾기 (주석 제외)
        global_docroot=$(grep -v "^[[:space:]]*#" "$main_conf" | sed '/<VirtualHost/,/<\/VirtualHost>/d' | grep "^[[:space:]]*DocumentRoot" | awk '{for(i=2;i<=NF;i++) print $i}' | tr -d '"' | head -1)
        
        if [ -n "$global_docroot" ]; then
            log_info "Global DocumentRoot detected in config: $global_docroot (in $main_conf)"
            all_roots_array+=("$global_docroot")
            global_docroot_exists_in_config=true
        else
            log_info "No global DocumentRoot directive found in $main_conf"
        fi
    fi
    
    # 2. apache2ctl -S로 실제 적용되는 Main DocumentRoot 확인
    local main_docroot=$(apache2ctl -S 2>&1 | grep "Main DocumentRoot" | awk '{print $NF}' | tr -d '"')
    if [ -n "$main_docroot" ]; then
        log_info "Main DocumentRoot (from apache2ctl -S): $main_docroot"
        
        # 설정 파일에 전역 DocumentRoot가 없는 경우
        if [ "$global_docroot_exists_in_config" = false ]; then
            log_info "WARNING: Global DocumentRoot not explicitly configured in $main_conf"
            log_info "Apache is using compiled default: $main_docroot"
            
            # 실제 적용되는 기본값을 검사 대상에 추가
            all_roots_array+=("$main_docroot")
            
            # 전역 변수에도 설정 (조치 시 필요)
            global_docroot="$main_docroot"
            
            # DOCROOT_CONFIG_MAP에 매핑 추가 (조치를 위해)
            if [ -n "$main_conf" ]; then
                DOCROOT_CONFIG_MAP["$main_docroot"]="$main_conf"
            fi
        elif [ "$main_docroot" != "$global_docroot" ]; then
            # 설정 파일의 값과 실제 적용되는 값이 다른 경우
            log_info "Note: apache2ctl -S reports different Main DocumentRoot"
            log_info "Config file: $global_docroot, Applied: $main_docroot"
            log_info "This may indicate Include directives or VirtualHost override"
        fi
    fi

    
    # 3. VirtualHost DocumentRoot 확인
    log_info "Checking VirtualHost DocumentRoots..."
    local vhost_count=0
    while IFS= read -r conf_file; do
        ((config_count++))
        log_info "Checking VirtualHost config: $conf_file"
        
        # VirtualHost 블록 추출
        local vhost_block=$(sed -n '/<VirtualHost/,/<\/VirtualHost>/p' "$conf_file")
        
        if [ -z "$vhost_block" ]; then
            log_info "No VirtualHost blocks found in $conf_file"
            continue
        fi
        
        # VirtualHost 블록 내의 DocumentRoot 추출
        while IFS= read -r vhost_root; do
            [ -z "$vhost_root" ] && continue
            ((vhost_count++))
            log_info "VirtualHost DocumentRoot found: $vhost_root (in $conf_file)"
            all_roots_array+=("$vhost_root")
        done < <(echo "$vhost_block" | grep "^[[:space:]]*DocumentRoot" | grep -v "^[[:space:]]*#" | awk '{for(i=2;i<=NF;i++) print $i}' | tr -d '"')
    done < <(get_all_active_config_files)
    
    log_info "Total VirtualHost DocumentRoots found: $vhost_count"
    
    # VirtualHost 설정 파일이 없고 전역 DocumentRoot도 없는 경우
    if [ $config_count -eq 0 ] && [ -z "$global_docroot" ]; then
        log_info "No DocumentRoot configuration found."
        detect_status="PASS"
        print_line_with_text "Detect Result"
        log_ok "Detect status: PASS (No DocumentRoot configuration found)"
        return 0
    fi

    # 설정 파일은 있지만 DocumentRoot가 없는 경우
    if [ ${#all_roots_array[@]} -eq 0 ]; then
        log_info "Configuration files found, but no DocumentRoot directives detected."
        detect_status="PASS"
        print_line_with_text "Detect Result"
        log_ok "Detect status: PASS (No DocumentRoot directives detected)"
        return 0
    fi

    detect_status="PASS"
    VULNERABLE_ROOTS=()
    VULNERABLE_CONFIGS=()
    VULNERABLE_TYPES=()
    
    # 취약한 경로만 필터링
    for root_path in "${all_roots_array[@]}"; do
        [ -z "$root_path" ] && continue
        
        # is_path_vulnerable 함수로 취약성 검사
        if is_path_vulnerable "$root_path"; then
            log_detected "Vulnerable Path Found: $root_path"
            detect_status="FAIL"
            
            VULNERABLE_ROOTS+=("$root_path")
            
            local conf_file="${DOCROOT_CONFIG_MAP[$root_path]}"
            
            # Global DocumentRoot 여부 판단
            if [ "$root_path" == "$global_docroot" ] && [ -n "$main_conf" ]; then
                VULNERABLE_TYPES+=("global")
                VULNERABLE_CONFIGS+=("$main_conf")
                log_info "Mapped to configuration file: $main_conf (Global DocumentRoot)"
            else
                VULNERABLE_TYPES+=("vhost")
                if [ -z "$conf_file" ] || [ ! -f "$conf_file" ]; then
                    log_info "Configuration file mapping not found for $root_path"
                    VULNERABLE_CONFIGS+=("")
                else
                    VULNERABLE_CONFIGS+=("$conf_file")
                    add_checked_file "$conf_file"
                    
                    # Main DocumentRoot 여부 표시 (apache2ctl -S 기준)
                    if [ "$root_path" == "$main_docroot" ]; then
                        log_info "Mapped to configuration file: $conf_file (Main DocumentRoot via VirtualHost)"
                    else
                        log_info "Mapped to configuration file: $conf_file"
                    fi
                fi
            fi
        else
            # 안전한 경로는 로그만 남기고 배열에 추가하지 않음
            log_info "Safe Path (skipped): $root_path"
        fi
    done

    if [ "$detect_status" == "FAIL" ]; then
        log_info "Total vulnerable DocumentRoots found: ${#VULNERABLE_ROOTS[@]}"
    else
        log_ok "All DocumentRoots are separated from default/system paths."
    fi

    print_line_with_text "Detect Result"
    if [[ "$detect_status" == "FAIL" ]]; then
        log_detected "Detect status: $detect_status"
    else
        log_ok "Detect status: $detect_status"
    fi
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

    # 취약한 경로가 없으면 종료
    if [ ${#VULNERABLE_ROOTS[@]} -eq 0 ]; then
        log_info "No vulnerable DocumentRoots to remediate."
        remediate_status="PASS"
        return
    fi

    local DO_REMEDIATE="yes"

    if [ "$MODE_NO_REMEDIATE" = true ]; then
        DO_REMEDIATE="no"
    elif [ "$MODE_AUTO_CONFIRM" != true ]; then
        read -rp "Proceed with remediation? (Y/n): " answer
        case "$answer" in
            [Yy]|"") DO_REMEDIATE="yes" ;;
            [Nn]) DO_REMEDIATE="no" ;;
            *) DO_REMEDIATE="yes" ;;
        esac
    fi

    log_file "[INFO] Proceed with remediation? (Y/n): $DO_REMEDIATE"

    if [ "$DO_REMEDIATE" == "no" ]; then
        log_info "Remediation skipped by user request."
        remediate_status="SKIPPED"
        return
    fi

    log_info "Starting remediation for ${#VULNERABLE_ROOTS[@]} vulnerable DocumentRoot(s)..."
    
    local total_roots=${#VULNERABLE_ROOTS[@]}
    local max_targets=${#TARGET_PATHS[@]}
    local success_count=0
    local fail_count=0
    
    for ((i=0; i<total_roots; i++)); do
        local old_root="${VULNERABLE_ROOTS[$i]}"
        local conf_file="${VULNERABLE_CONFIGS[$i]}"
        local vuln_type="${VULNERABLE_TYPES[$i]}"
        local new_root=""
        
        # Global DocumentRoot의 경우 재탐색 불필요
        if [ "$vuln_type" != "global" ]; then
            if [ -z "$conf_file" ] || [ ! -f "$conf_file" ]; then
                log_info "Retrying configuration file search for: $old_root"
                
                while IFS= read -r active_conf; do
                    local vhost_block=$(sed -n '/<VirtualHost/,/<\/VirtualHost>/p' "$active_conf")
                    if echo "$vhost_block" | grep -q "DocumentRoot.*${old_root}"; then
                        conf_file="$active_conf"
                        log_info "Found DocumentRoot in: $conf_file"
                        break
                    fi
                done < <(get_all_active_config_files)
                
                if [ -z "$conf_file" ] || [ ! -f "$conf_file" ]; then
                    log_error "Cannot find configuration file for DocumentRoot: $old_root"
                    ((fail_count++))
                    continue
                fi
            fi
        fi
        
        if [ $i -lt $max_targets ]; then
            new_root="${TARGET_PATHS[$i]}"
        else
            if [ "$MODE_AUTO_CONFIRM" == "true" ]; then
                log_info "No more target paths available. Using default."
                if [ "$vuln_type" == "global" ]; then
                    new_root="/www/global_docroot"
                else
                    new_root="/www/docroot_$((i+1))"
                fi
            else
                if [ "$vuln_type" == "global" ]; then
                    log_info "Enter target path for Global DocumentRoot '$old_root' (default: /www/global_docroot):"
                else
                    log_info "Enter target path for DocumentRoot '$old_root' (default: /www/docroot_$((i+1))):"
                fi
                read -rp ">> Path: " user_input
                if [ -z "$user_input" ]; then
                    if [ "$vuln_type" == "global" ]; then
                        new_root="/www/global_docroot"
                    else
                        new_root="/www/docroot_$((i+1))"
                    fi
                else
                    new_root="$user_input"
                fi
            fi
        fi
        
        if ! check_path_safety "$new_root"; then
            log_error "Target path '$new_root' failed safety check."
            ((fail_count++))
            continue
        fi
        
        log_info "[$((i+1))/$total_roots] Remediating: $old_root -> $new_root"
        log_info "Configuration file: $conf_file"
        log_info "Type: $vuln_type"
        
        # 타입에 따라 적절한 함수 호출
        local result=1
        if [ "$vuln_type" == "global" ]; then
            if apply_main_docroot_change "$old_root" "$new_root" "$conf_file"; then
                result=0
            fi
        else
            if apply_docroot_change "$old_root" "$new_root" "$conf_file"; then
                result=0
            fi
        fi
        
        if [ $result -eq 0 ]; then
            ((success_count++))
            log_patched "Successfully updated DocumentRoot in $conf_file"
            
            if [ -d "$old_root" ] && [ "$(ls -A "$old_root" 2>/dev/null)" ]; then
                log_info "Old DocumentRoot '$old_root' contains files."
                log_info "Consider migrating: cp -a $old_root/* $new_root/"
            fi
        else
            ((fail_count++))
            log_error "Failed to remediate DocumentRoot: $old_root"
        fi
    done
    
    if [ $success_count -gt 0 ]; then
        if restart_apache_safely; then
            remediate_status="PASS"
            log_ok "Remediation completed: $success_count succeeded, $fail_count failed"
        else
            remediate_status="FAIL"
            log_error "Apache restart failed. Manual intervention required."
        fi
    else
        remediate_status="FAIL"
        log_error "No DocumentRoots were successfully remediated."
    fi

    print_line_with_text "Remediate Result"
    if [[ "$remediate_status" == "FAIL" ]]; then
        log_detected "Remediate status: $remediate_status"
    else
        log_ok "Remediate status: $remediate_status"
    fi

    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    
    if [ -d "$BACKUP_DIR" ]; then
        local backup_files=$(find "$BACKUP_DIR" -type f -name "*.${SESSION_TIME}.bak" 2>/dev/null)
        if [ -n "$backup_files" ]; then
            while read -r bfile; do
                log_info "$bfile"
            done <<< "$backup_files"
        fi
    fi
}

write_json() {
    local detected_doc_root=""
    local current_doc_root=""
    
    if [ ${#VULNERABLE_ROOTS[@]} -gt 0 ]; then
        detected_doc_root="${VULNERABLE_ROOTS[*]}"
        detected_doc_root="${detected_doc_root// /, }"
        
        if [ "$remediate_status" == "PASS" ] && [ ${#TARGET_PATHS[@]} -gt 0 ]; then
            current_doc_root="${TARGET_PATHS[*]}"
            current_doc_root="${current_doc_root// /, }"
        else
            current_doc_root="$detected_doc_root"
        fi
    else
        detected_doc_root="N/A"
        current_doc_root="N/A"
    fi
    
    cat <<EOF > "$JSON_FILE"
{
  "date": "$REPORT_TIMESTAMP",
  "control_family": ["AC-3", "AC-6"],
  "check_target": "Separation of Web Service Areas",
  "discussion": "Good: DocumentRoot is configured as a separate directory.\nVulnerable: DocumentRoot is configured as the default directory.",
  "check_content": "If the DocumentRoot is configured to a default path (e.g., /usr/local/apache/htdocs, /usr/local/apache2/htdocs, /var/www/html), it must be reconfigured in a separate directory (e.g., /www) distinct from system-critical directories such as /etc, /bin, /sbin, and /usr",
  "fix_text": "Step 1) Open the httpd.conf file located in /[Apache_home]/conf/ using a text editor (e.g., vi).\nStep 2) Modify the DocumentRoot directive to specify a separate directory, ensuring it replaces any default paths such as /usr/local/apache/htdocs, /usr/local/apache2/htdocs, or /var/www/html.",
  "payload": {
    "severity": "high",
    "port": [80],
    "service": ["httpd", "apache2"],
    "protocol": ["TCP"],
    "threat": [
      "Privilege Escalation",
      "Unauthorized System File Access",
      "Information Disclosure"
    ],
    "TTP": [
      "T1078.004",
      "T1552.001",
      "T1083"
    ],
    "files_checked": $files_checked
  },
  "results": [
    {
      "phase": "detect",
      "status": "$detect_status",
      "document_root": "$detected_doc_root"
    },
    {
      "phase": "remediate",
      "status": "$remediate_status",
      "document_root": "$current_doc_root"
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