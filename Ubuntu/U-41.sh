#!/bin/bash
# U-41: 웹서비스 영역의 분리 (DocumentRoot 분리) — 탐지 전용

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
LOG_FILE="$DIR/logs/U-41.log"
JSON_FILE="$DIR/results/U-41.json"

DETECT_STATUS="PASS"
REMEDIATE_STATUS="N/A"

declare -a VULNERABLE_ROOTS=()
declare -A DOCROOT_CONFIG_MAP

BF_DOCUMENT_ROOT="N/A"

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
# 경로 취약성 판단
# ==============================================================================

# KISA 기준 기본/취약 경로 여부 (0=취약, 1=안전)
is_path_vulnerable() {
    local check_path="$1"
    [ -z "$check_path" ] && return 1

    local default_paths=(
        "/var/www/html" "/var/www"
        "/usr/local/apache/htdocs" "/usr/local/apache2/htdocs"
    )
    for d_path in "${default_paths[@]}"; do
        [[ "${check_path%/}" == "${d_path%/}" ]] && return 0
    done

    local system_dirs=(
        "/etc" "/bin" "/sbin" "/usr/bin" "/usr/sbin"
        "/lib" "/lib64" "/boot" "/root" "/sys" "/proc" "/dev"
    )
    for s_path in "${system_dirs[@]}"; do
        [[ "$check_path" == "$s_path"* ]] && return 0
    done

    return 1
}

# ==============================================================================
# 설정 파일 탐색
# ==============================================================================

# sites-enabled 활성 설정 파일 목록 반환
get_all_active_config_files() {
    local -a result=()

    while IFS= read -r file; do
        if [ -L "$file" ]; then
            local real_path
            real_path=$(readlink -f "$file")
            [ -f "$real_path" ] && result+=("$real_path")
        elif [ -f "$file" ]; then
            result+=("$file")
        fi
    done < <(find /etc/apache2/sites-enabled/ -name "*.conf" 2>/dev/null)

    if [ ${#result[@]} -eq 0 ]; then
        while IFS= read -r file; do
            [ -f "$file" ] && result+=("$file")
        done < <(find /etc/apache2/sites-available/ -name "*.conf" 2>/dev/null)
    fi

    [ ${#result[@]} -gt 0 ] && printf '%s\n' "${result[@]}" | sort -u
}

# 메인 apache2.conf 경로 반환
get_main_config_file() {
    local server_root server_config
    server_root=$(apache2ctl -V 2>/dev/null | grep "HTTPD_ROOT" | cut -d'"' -f2)
    server_config=$(apache2ctl -V 2>/dev/null | grep "SERVER_CONFIG_FILE" | cut -d'"' -f2)

    if [ -n "$server_root" ] && [ -n "$server_config" ]; then
        local full_path="${server_root}/${server_config}"
        [ -f "$full_path" ] && { echo "$full_path"; return 0; }
    fi

    for conf_path in /etc/apache2/apache2.conf /etc/httpd/conf/httpd.conf; do
        [ -f "$conf_path" ] && { echo "$conf_path"; return 0; }
    done
    return 1
}

# DocumentRoot → 설정파일 매핑 구성
build_docroot_config_map() {
    while IFS= read -r conf_file; do
        local vhost_block
        vhost_block=$(sed -n '/<VirtualHost/,/<\/VirtualHost>/p' "$conf_file")
        while IFS= read -r docroot; do
            [ -z "$docroot" ] && continue
            DOCROOT_CONFIG_MAP["$docroot"]="$conf_file"
        done < <(echo "$vhost_block" \
            | grep "^[^#]*DocumentRoot" \
            | awk '{for(i=2;i<=NF;i++) print $i}' | tr -d '"')
    done < <(get_all_active_config_files)

    local main_conf
    main_conf=$(get_main_config_file)
    if [ -n "$main_conf" ] && [ -f "$main_conf" ]; then
        local global_docroot
        global_docroot=$(grep -v "^[[:space:]]*#" "$main_conf" \
            | sed '/<VirtualHost/,/<\/VirtualHost>/d' \
            | grep "^[[:space:]]*DocumentRoot" \
            | awk '{for(i=2;i<=NF;i++) print $i}' | tr -d '"' | head -1)
        [ -n "$global_docroot" ] && DOCROOT_CONFIG_MAP["$global_docroot"]="$main_conf"
    fi
}

# ==============================================================================

detect() {
    log "============================================================="
    log "\t\t[U-41] Web Service Area Separation (DocumentRoot)"
    log "============================================================="
    log_info "Time: $TS"

    if ! command -v apache2ctl > /dev/null 2>&1; then
        log_info "apache2ctl not found — Apache not installed."
        DETECT_STATUS="PASS"
        log "\n======================= Detect Result ======================="
        log_ok "Detect status: PASS"
        log_ok "Apache2 is not installed."
        log "=============================================================\n"
        return 0
    fi

    build_docroot_config_map

    local -a all_roots=()
    local main_conf global_docroot

    # 전역 DocumentRoot (apache2.conf)
    main_conf=$(get_main_config_file)
    if [ -n "$main_conf" ] && [ -f "$main_conf" ]; then
        log_info "Main config: $main_conf"
        global_docroot=$(grep -v "^[[:space:]]*#" "$main_conf" \
            | sed '/<VirtualHost/,/<\/VirtualHost>/d' \
            | grep "^[[:space:]]*DocumentRoot" \
            | awk '{for(i=2;i<=NF;i++) print $i}' | tr -d '"' | head -1)
        [ -n "$global_docroot" ] && all_roots+=("$global_docroot")
    fi

    # apache2ctl -S 로 실제 적용 중인 Main DocumentRoot 보완 (compiled-in 기본값 대비)
    local ctl_docroot
    ctl_docroot=$(apache2ctl -S 2>&1 | grep "Main DocumentRoot" | awk '{print $NF}' | tr -d '"')
    if [ -n "$ctl_docroot" ] && [ -z "$global_docroot" ]; then
        log_info "Main DocumentRoot (apache2ctl -S): $ctl_docroot"
        all_roots+=("$ctl_docroot")
        [ -n "$main_conf" ] && DOCROOT_CONFIG_MAP["$ctl_docroot"]="$main_conf"
    fi

    # VirtualHost DocumentRoot
    while IFS= read -r conf_file; do
        local vhost_block
        vhost_block=$(sed -n '/<VirtualHost/,/<\/VirtualHost>/p' "$conf_file")
        [ -z "$vhost_block" ] && continue
        while IFS= read -r vhost_root; do
            [ -z "$vhost_root" ] && continue
            log_info "VirtualHost DocumentRoot: $vhost_root ($conf_file)"
            all_roots+=("$vhost_root")
        done < <(echo "$vhost_block" \
            | grep "^[[:space:]]*DocumentRoot" | grep -v "^[[:space:]]*#" \
            | awk '{for(i=2;i<=NF;i++) print $i}' | tr -d '"')
    done < <(get_all_active_config_files)

    if [ ${#all_roots[@]} -eq 0 ]; then
        DETECT_STATUS="PASS"
        log "\n======================= Detect Result ======================="
        log_ok "Detect status: PASS"
        log_ok "No DocumentRoot directives found."
        log "=============================================================\n"
        return 0
    fi

    VULNERABLE_ROOTS=()
    for root_path in "${all_roots[@]}"; do
        [ -z "$root_path" ] && continue
        if is_path_vulnerable "$root_path"; then
            DETECT_STATUS="FAIL"
            VULNERABLE_ROOTS+=("$root_path")
            local conf_file="${DOCROOT_CONFIG_MAP[$root_path]:-unknown}"
            log_detected "Vulnerable DocumentRoot: $root_path (in $conf_file)"
        else
            log_info "Safe DocumentRoot: $root_path"
        fi
    done

    if [ ${#VULNERABLE_ROOTS[@]} -gt 0 ]; then
        BF_DOCUMENT_ROOT=$(IFS=','; echo "${VULNERABLE_ROOTS[*]}")
    fi

    log "\n======================= Detect Result ======================="
    if [ "$DETECT_STATUS" = "FAIL" ]; then
        log_detected "Detect status: FAIL"
        log_detected "DocumentRoot is set to a default/system path."
        log_info "Manual action required: change DocumentRoot to a separate directory (e.g., /www)."
    else
        log_ok "Detect status: PASS"
        log_ok "All DocumentRoots are separated from default/system paths."
    fi
    log "=============================================================\n"
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["AC-3", "AC-6"],
    "check_target": "Web service area separation (DocumentRoot outside default/system paths)",
    "discussion": "Good: Apache not installed, or DocumentRoot is a custom separate directory.\\nVulnerable: DocumentRoot is set to a default path (/var/www/html, /var/www) or system directory.",
    "check_content": "apache2ctl -S | grep DocumentRoot\\ngrep -r 'DocumentRoot' /etc/apache2/sites-enabled/",
    "fix_text": "Change DocumentRoot to a custom directory (e.g., /www) in apache2.conf or VirtualHost config, then restart apache2.",
    "payload": {
        "severity": "high",
        "port": [80, 443],
        "service": ["apache2", "httpd"],
        "protocol": ["TCP"],
        "threat": ["Unauthorized system file access", "Information disclosure via default web root"],
        "TTP": ["T1083", "T1552.001"],
        "files_checked": ["/etc/apache2/apache2.conf", "/etc/apache2/sites-enabled/"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "document_root": "$BF_DOCUMENT_ROOT"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "document_root": "$BF_DOCUMENT_ROOT"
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
