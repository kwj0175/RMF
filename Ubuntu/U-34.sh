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
ZONE_TRANSFER="none"
DETECT_STATUS="FAIL"
REMEDIATE_STATUS="FAIL"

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
    local ts base name
    mkdir -p "$BACKUP_DIR"
    ts=$(date '+%Y%m%d_%H%M%S')
    base="$(basename "$src")"
    name="${base}.${ts}.bak"
    BACKUP_FILE="$BACKUP_DIR/$name"
    if [ -f "$src" ]; then
        cp -p -- "$src" "$BACKUP_FILE"
        log_backup "$src -> $name"
    else
        log_backup "$src no backup"
    fi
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

    if pgrep -x "named" > /dev/null; then
        DNS_ACTIVE="yes"
        if [ -f "$NAMED_CONF" ]; then
            if ! grep -qi "allow-transfer" "$NAMED_CONF"; then
                ZONE_TRANSFER="Not set (Default Allow Any)"
                DETECT_STATUS="FAIL"
                MSG="$ZONE_TRANSFER"
            
            elif grep -qiE "allow-transfer.*any" "$NAMED_CONF"; then
                ZONE_TRANSFER="Allowed any (Vulnerable)"
                DETECT_STATUS="FAIL"
                MSG="$ZONE_TRANSFER"
            
            else
                ZONE_TRANSFER="Restricted (Safe)"
                DETECT_STATUS="PASS"
                MSG="$ZONE_TRANSFER"
            fi
            # G4: zone 블록 내 allow-transfer { any } 검사
            if [ "$DETECT_STATUS" = "PASS" ] && [ -f "$NAMED_CONF_LOCAL" ]; then
                if grep -qiE "allow-transfer[[:space:]]*\{[[:space:]]*any" "$NAMED_CONF_LOCAL"; then
                    ZONE_TRANSFER="Zone-level allow-transfer { any; } detected"
                    DETECT_STATUS="FAIL"
                    MSG="$ZONE_TRANSFER"
                fi
            fi
        else
            ZONE_TRANSFER="Config file missing"
            DETECT_STATUS="FAIL"
            MSG="$ZONE_TRANSFER"
        fi
    else
        DNS_ACTIVE="no"
        ZONE_TRANSFER="N/A"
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
        case "$answer" in [Yy]|"") DO_REMEDIATE="yes" ;; [Nn]) DO_REMEDIATE="no" ;; *) DO_REMEDIATE="yes" ;; esac
    fi
    
    if [ "$DO_REMEDIATE" == "no" ]; then 
        log_info "Skipped."
        REMEDIATE_STATUS="FAIL"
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

    [ -x "$(command -v systemctl)" ] && systemctl restart bind9 2>/dev/null
    
    log_info "All remediation actions completed successfully."
    log ""
    log "======================== Remediate Result ========================"

    RECHECK_FAIL=0
    if ! grep -qi "allow-transfer" "$NAMED_CONF" || grep -qiE "allow-transfer.*any" "$NAMED_CONF"; then
        RECHECK_FAIL=1
    fi
    if [ -f "$NAMED_CONF_LOCAL" ] && grep -qiE "allow-transfer[[:space:]]*\{[^}]*any" "$NAMED_CONF_LOCAL"; then
        RECHECK_FAIL=1
    fi
    if [ "$RECHECK_FAIL" -eq 0 ]; then
        REMEDIATE_STATUS="PASS"
        FINAL_MSG="Zone transfer restricted"
    else
        REMEDIATE_STATUS="FAIL"
        FINAL_MSG="Failed to restrict zone transfer"
    fi

    if [ "$REMEDIATE_STATUS" = "PASS" ]; then
        log_ok "Remediate status: PASS"
        log_ok "$FINAL_MSG"
    else
        log_detected "Remediate status: FAIL"
        log_detected "$FINAL_MSG"
    fi
    log "=================================================================="
}

write_json() {
    local detect_val=""
    local remediate_val=""

    if [ "$DNS_ACTIVE" == "no" ]; then
        detect_val="N/A"
        remediate_val="N/A"
    else
        detect_val="$ZONE_TRANSFER"
        if [ "$REMEDIATE_STATUS" == "PASS" ]; then
            remediate_val="Restricted"
        else
            remediate_val="Vulnerable"
        fi
    fi

    cat > "$JSON_FILE" <<EOF
{
  "date": "$TS",
  "control_family": ["CM-6"],
  "check_target": "DNS Zone Transfer Restriction",
  "discussion": "Good: Zone transfer is restricted to authorized servers.\\nVulnerable: Zone transfer is allowed to 'any' or option is missing (Default Allow).",
  "check_content": "# grep -i \"allow-transfer\" $NAMED_CONF",
  "fix_text": "Step 1) Open $NAMED_CONF.\\nStep 2) Add or update: allow-transfer { none; };\\nStep 3) Restart BIND service.",
  "payload": {
    "severity": "medium",
    "port": [53],
    "service": ["bind"],
    "protocol": ["TCP"],
    "threat": ["Information Leakage"],
    "TTP": ["T1590"],
    "files_checked": ["$NAMED_CONF", "$NAMED_CONF_LOCAL"]
  },
  "results": [
    {
      "phase": "detect",
      "status": "$DETECT_STATUS",
      "dns_active": "$DNS_ACTIVE",
      "zone_transfer": "$detect_val"
    },
    {
      "phase": "remediate",
      "status": "$REMEDIATE_STATUS",
      "dns_active": "$DNS_ACTIVE",
      "zone_transfer": "$remediate_val"
    }
  ]
}
EOF
    log ""
    log_info "$LOG_FILE"
    log_info "$JSON_FILE"
    if [ -n "$BACKUP_FILE" ]; then log_info "$BACKUP_FILE"; fi || log_info "$BACKUP_DIR no backup"
}

main() {
  init_path
  detect
  remediate
  write_json
}

main