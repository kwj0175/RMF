#!/bin/bash
# U-34: DNS Zone Transfer 설정 제한

TS="$(date '+%Y-%m-%dT%H:%M:%S%z')"
DIR="$(cd "$(dirname "$0")" && pwd)"
_AUTO_ARG="${1:-}"
LOG_FILE="$DIR/logs/U-34.log"
JSON_FILE="$DIR/results/U-34.json"
BACKUP_DIR="$DIR/backup/U-34"

NAMED_CONF="/etc/bind/named.conf.options"
NAMED_CONF_LOCAL="/etc/bind/named.conf.local"

DNS_ACTIVE="no"
DETECT_STATUS="PASS"
REMEDIATE_STATUS="FAIL"
BACKUP_MADE="no"

BF_ZONE_TRANSFER="N/A"
AF_ZONE_TRANSFER="N/A"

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

backup() {
    local src="$1"
    if [ ! -e "$src" ]; then
        return
    fi

    local ts base name backup_path
    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    backup_path="$BACKUP_DIR/$name"

    cp -p -- "$src" "$backup_path"
    log_backup "$src -> $backup_path"
    BACKUP_MADE="yes"
}

init_path() {
    mkdir -p "$(dirname "$LOG_FILE")" "$(dirname "$JSON_FILE")" "$BACKUP_DIR"
    [ "$(id -u)" -ne 0 ] && { log_error "Root privileges required."; exit 1; }
}

detect() {
    log "================================================================"
    log "            [U-34] DNS Zone Transfer Restriction              "
    log "================================================================"
    log_info "$(date '+%Y-%m-%dT%H:%M:%S%z')"
    log_info "assessment file: $NAMED_CONF"
    log ""
    log "========================= Detect Result ========================="

    if ps -ef | grep -E "\bnamed\b" | grep -v grep > /dev/null 2>&1 || \
       { command -v systemctl > /dev/null 2>&1 && \
         { systemctl is-active named.service 2>/dev/null | grep -Eq "^(active|activating)" || \
           systemctl is-active bind9.service 2>/dev/null | grep -Eq "^(active|activating)"; }; }; then
        DNS_ACTIVE="yes"
        if [ -f "$NAMED_CONF" ]; then
            if ! grep -qi "allow-transfer" "$NAMED_CONF"; then
                BF_ZONE_TRANSFER="Not set (Default Allow Any)"
                DETECT_STATUS="FAIL"
                MSG="$BF_ZONE_TRANSFER"

            elif grep -qiE "allow-transfer.*any" "$NAMED_CONF"; then
                BF_ZONE_TRANSFER="Allowed any (Vulnerable)"
                DETECT_STATUS="FAIL"
                MSG="$BF_ZONE_TRANSFER"

            else
                BF_ZONE_TRANSFER="Restricted"
                DETECT_STATUS="PASS"
                MSG="$BF_ZONE_TRANSFER"
            fi
            # zone 블록 내 allow-transfer { any } 검사
            if [ "$DETECT_STATUS" = "PASS" ] && [ -f "$NAMED_CONF_LOCAL" ]; then
                if grep -qiE "allow-transfer[[:space:]]*\{[[:space:]]*any" "$NAMED_CONF_LOCAL"; then
                    BF_ZONE_TRANSFER="Zone-level allow-transfer { any; } detected"
                    DETECT_STATUS="FAIL"
                    MSG="$BF_ZONE_TRANSFER"
                fi
            fi
        else
            BF_ZONE_TRANSFER="Config file missing"
            DETECT_STATUS="FAIL"
            MSG="$BF_ZONE_TRANSFER"
        fi
    else
        DNS_ACTIVE="no"
        BF_ZONE_TRANSFER="N/A"
        DETECT_STATUS="PASS"
        MSG="DNS service is not active"
    fi

    if [ "$DETECT_STATUS" = "PASS" ]; then
        log_ok "Detect status: PASS"
        log_ok "$MSG"
    else
        log_detected "Detect status: FAIL"
        log_detected "$MSG"
    fi
    log "================================================================="
}

remediate() {
    if [ "$DETECT_STATUS" = "PASS" ]; then 
        REMEDIATE_STATUS="PASS"
        return 0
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

    if [ "$DO_REMEDIATE" = "no" ]; then
        log_info "Remediation skipped by user request."
        REMEDIATE_STATUS="SKIPPED"
        AF_ZONE_TRANSFER="$BF_ZONE_TRANSFER"
        return 0
    fi

    log "----------------------- Remediation -----------------------"
    backup "$NAMED_CONF"
    
    if [ -f "$NAMED_CONF" ]; then
        if grep -qi "allow-transfer" "$NAMED_CONF"; then
            perl -i -0pe 's/allow-transfer\s*\{[^}]*\}/allow-transfer { none; };/gi' "$NAMED_CONF"
            log_patched "Updated allow-transfer to none"
        else
            if grep -q "options[[:space:]]*{" "$NAMED_CONF"; then
                sed -i '/options[[:space:]]*{/a \        allow-transfer { none; };' "$NAMED_CONF"
                log_patched "Inserted allow-transfer { none; }; into options"
            else
                echo "options { allow-transfer { none; }; };" >> "$NAMED_CONF"
                log_patched "Appended options block with allow-transfer"
            fi
        fi
    fi

    if [ -f "$NAMED_CONF_LOCAL" ]; then
        if grep -qiE "allow-transfer[[:space:]]*\{[^}]*any" "$NAMED_CONF_LOCAL"; then
            backup "$NAMED_CONF_LOCAL"
            perl -i -0pe 's/allow-transfer\s*\{[^}]*any[^}]*\}/allow-transfer { none; };/gi' "$NAMED_CONF_LOCAL"
            log_patched "Fixed zone-level allow-transfer in $NAMED_CONF_LOCAL"
        fi
    fi

    log_info "NOTE: Restart BIND to apply changes: systemctl restart bind9"
    log ""
    log "======================== Remediate Result ========================"

    local recheck_fail=0
    if ! grep -qi "allow-transfer" "$NAMED_CONF" || grep -qiE "allow-transfer.*any" "$NAMED_CONF"; then
        recheck_fail=1
    fi
    if [ -f "$NAMED_CONF_LOCAL" ] && grep -qiE "allow-transfer[[:space:]]*\{[^}]*any" "$NAMED_CONF_LOCAL"; then
        recheck_fail=1
    fi

    if [ "$recheck_fail" -eq 0 ]; then
        REMEDIATE_STATUS="PASS"
        AF_ZONE_TRANSFER="Restricted"
        log_ok "Remediate status: PASS"
        log_ok "$AF_ZONE_TRANSFER"
    else
        REMEDIATE_STATUS="FAIL"
        AF_ZONE_TRANSFER="Failed to restrict zone transfer"
        log_detected "Remediate status: FAIL"
        log_detected "$AF_ZONE_TRANSFER"
    fi
    log "=================================================================="
}

write_json() {
    cat > "$JSON_FILE" <<EOF
{
    "date": "$TS",
    "control_family": ["CM-6"],
    "check_target": "DNS Zone Transfer restriction (allow-transfer)",
    "discussion": "Good: DNS is not running, or allow-transfer is restricted to specific hosts.\\nVulnerable: allow-transfer allows any host, enabling full zone data enumeration.",
    "check_content": "grep -i 'allow-transfer' /etc/bind/named.conf.options\\ngrep -i 'allow-transfer' /etc/bind/named.conf.local",
    "fix_text": "Add 'allow-transfer { none; };' in options block of /etc/bind/named.conf.options, then restart bind9.",
    "payload": {
        "severity": "medium",
        "port": [53],
        "service": ["bind9", "named"],
        "protocol": ["TCP"],
        "threat": ["DNS zone data enumeration via unauthorized zone transfer"],
        "TTP": ["T1590"],
        "files_checked": ["$NAMED_CONF", "$NAMED_CONF_LOCAL"]
    },
    "results": [
        {
            "phase": "detect",
            "status": "$DETECT_STATUS",
            "dns_active": "$DNS_ACTIVE",
            "zone_transfer": "$BF_ZONE_TRANSFER"
        },
        {
            "phase": "remediate",
            "status": "$REMEDIATE_STATUS",
            "dns_active": "$DNS_ACTIVE",
            "zone_transfer": "$AF_ZONE_TRANSFER"
        }
    ]
}
EOF
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ "$BACKUP_MADE" = "yes" ]; then
        log_info "$BACKUP_DIR"
    fi
}

main() {
  init_path
  detect
  remediate
  write_json
}

main