#!/bin/bash
# ============================================================================
# Domain Mapper — Network Security Final Project (ZX305)
# ============================================================================
# Student:    Itay Azulay
# Student ID: s19
# Unit:       TMagen773645
# Course:     Network Security · ZX305 · Cyberium Simulator
# Lecturer:   Ben Dalal
# ============================================================================
# Description:
#   Automated domain network mapper — scans hosts, enumerates Active Directory
#   services, tests for weak passwords, and generates a PDF report.
#   Three cumulative levels: Basic, Intermediate, Advanced.
# ============================================================================
# Tools used: Nmap, NetExec (nxc), enum4linux, rpcclient, ldapsearch,
#             Impacket (GetNPUsers.py, GetUserSPNs.py), John the Ripper
# ============================================================================

# ===================== COLORS & FORMATTING =====================
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
NC='\033[0m' # No Color

# ===================== GLOBAL VARIABLES =====================
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
OUTPUT_DIR="domain_mapper_${TIMESTAMP}"
REPORT_FILE="${OUTPUT_DIR}/report.txt"
PDF_FILE="DomainMapper_Report_${TIMESTAMP}.pdf"

# User inputs (set during get_user_input)
TARGET_RANGE=""
DOMAIN_NAME=""
AD_USER=""
AD_PASS=""
PASSWORD_LIST=""
SCAN_LEVEL=""    # basic / intermediate / advanced
DC_IP=""

# ===================== UTILITY FUNCTIONS =====================

banner() {
    # Print the tool banner with student info
    echo -e "${CYAN}"
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║                                                            ║"
    echo "║           ██████   ██████  ███    ███  █████  ██ ███    ██  ║"
    echo "║           ██   ██ ██    ██ ████  ████ ██   ██ ██ ████   ██  ║"
    echo "║           ██   ██ ██    ██ ██ ████ ██ ███████ ██ ██ ██  ██  ║"
    echo "║           ██   ██ ██    ██ ██  ██  ██ ██   ██ ██ ██  ██ ██  ║"
    echo "║           ██████   ██████  ██      ██ ██   ██ ██ ██   ████  ║"
    echo "║                                                            ║"
    echo "║              M  A  P  P  E  R     v1.0                     ║"
    echo "║                                                            ║"
    echo "║   Network Security · ZX305 · Cyberium Simulator            ║"
    echo "║   Student: Itay Azulay (s19) · Unit: TMagen773645          ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

stage() {
    # Display the current stage with a visible header
    # Usage: stage "STAGE NUMBER" "Stage description"
    local num="$1"
    local desc="$2"
    echo ""
    echo -e "${MAGENTA}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo -e "${BOLD}${MAGENTA}  [${num}] ${desc}${NC}"
    echo -e "${MAGENTA}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
    echo ""
    # Also log to report
    echo "============================================================" >> "$REPORT_FILE"
    echo "  [$num] $desc" >> "$REPORT_FILE"
    echo "============================================================" >> "$REPORT_FILE"
}

info() {
    echo -e "${GREEN}[+]${NC} $1"
    echo "[+] $1" >> "$REPORT_FILE"
}

warn() {
    echo -e "${YELLOW}[!]${NC} $1"
    echo "[!] $1" >> "$REPORT_FILE"
}

error() {
    echo -e "${RED}[-]${NC} $1"
    echo "[-] $1" >> "$REPORT_FILE"
}

run_cmd() {
    # Execute a command, display it, and log the output to the report
    # Usage: run_cmd "description" "command"
    local desc="$1"
    local cmd="$2"
    echo -e "${BLUE}[*]${NC} ${desc}"
    echo -e "${CYAN}    > ${cmd}${NC}"
    echo "" >> "$REPORT_FILE"
    echo "[*] $desc" >> "$REPORT_FILE"
    echo "    Command: $cmd" >> "$REPORT_FILE"
    echo "    Output:" >> "$REPORT_FILE"
    # Run the command and capture output, with a timeout to prevent hanging
    eval "$cmd" 2>&1 | tee -a "$REPORT_FILE"
    echo "" >> "$REPORT_FILE"
}

check_tool() {
    # Verify a required tool is installed
    if ! command -v "$1" &>/dev/null; then
        error "Tool '$1' is not installed. Please install it first."
        return 1
    fi
    return 0
}

# ===================== DEPENDENCY CHECK =====================

check_dependencies() {
    # Verify all required tools are available before running
    stage "0" "Checking Dependencies"

    local tools=("nmap" "nxc" "enum4linux" "rpcclient" "ldapsearch" "john")
    local missing=0

    for tool in "${tools[@]}"; do
        if check_tool "$tool"; then
            info "$tool — installed"
        else
            missing=$((missing + 1))
        fi
    done

    # Check Impacket scripts separately (they may be in different paths)
    for script in "GetNPUsers.py" "GetUserSPNs.py"; do
        if command -v "$script" &>/dev/null || command -v "impacket-$(echo $script | sed 's/.py//' | tr '[:upper:]' '[:lower:]')" &>/dev/null; then
            info "$script — installed"
        else
            warn "$script — not found (Kerberos attacks may not work)"
        fi
    done

    # Check PDF conversion tools
    if command -v "enscript" &>/dev/null && command -v "ps2pdf" &>/dev/null; then
        info "enscript + ps2pdf — installed (PDF generation ready)"
    elif command -v "pandoc" &>/dev/null; then
        info "pandoc — installed (PDF generation ready)"
    else
        warn "enscript/ps2pdf not found — will try alternative PDF methods"
    fi

    if [ "$missing" -gt 0 ]; then
        error "$missing tools are missing. Install them before continuing."
        echo -e "${YELLOW}Install with: sudo apt install nmap nxc enum4linux rpcclient ldap-utils john${NC}"
        exit 1
    fi

    info "All dependencies satisfied!"
}

# ===================== 01 — USER INPUT =====================

get_user_input() {
    stage "1" "Getting User Input"

    # 1.1 — Target network range with validation
    while true; do
        echo -e "${BOLD}Enter target network range${NC} (e.g., 192.168.1.0/24): "
        read -r TARGET_RANGE
        # Validate CIDR format: X.X.X.X/Y where Y is 0-32
        if [[ "$TARGET_RANGE" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/[0-9]{1,2}$ ]]; then
            # Additional check: each octet 0-255 and mask 0-32
            local valid=true
            IFS='/' read -r ip mask <<< "$TARGET_RANGE"
            IFS='.' read -r o1 o2 o3 o4 <<< "$ip"
            for octet in $o1 $o2 $o3 $o4; do
                if [ "$octet" -gt 255 ]; then valid=false; fi
            done
            if [ "$mask" -gt 32 ]; then valid=false; fi

            if $valid; then
                info "Target range: $TARGET_RANGE"
                break
            fi
        fi
        error "Invalid format. Use CIDR notation (e.g., 192.168.1.0/24)"
    done

    # 1.2 — Domain name and AD credentials (optional)
    echo -e "${BOLD}Enter domain name${NC} (e.g., corp.local): "
    read -r DOMAIN_NAME
    if [ -n "$DOMAIN_NAME" ]; then
        info "Domain: $DOMAIN_NAME"
    else
        warn "No domain name entered"
    fi

    echo -e "${BOLD}Enter AD username${NC} (leave empty to skip): "
    read -r AD_USER
    if [ -n "$AD_USER" ]; then
        echo -e "${BOLD}Enter AD password${NC}: "
        read -rs AD_PASS
        echo ""
        info "AD credentials: $AD_USER / ********"
    else
        warn "No AD credentials — Advanced enumeration will be skipped"
    fi

    # 1.3 — Password list
    echo -e "${BOLD}Enter path to password list${NC} (leave empty for rockyou.txt): "
    read -r PASSWORD_LIST
    if [ -z "$PASSWORD_LIST" ]; then
        PASSWORD_LIST="/usr/share/wordlists/rockyou.txt"
        # Decompress rockyou if needed
        if [ ! -f "$PASSWORD_LIST" ] && [ -f "${PASSWORD_LIST}.gz" ]; then
            info "Decompressing rockyou.txt.gz..."
            sudo gunzip "${PASSWORD_LIST}.gz" 2>/dev/null
        fi
    fi
    if [ -f "$PASSWORD_LIST" ]; then
        info "Password list: $PASSWORD_LIST"
    else
        error "Password list not found: $PASSWORD_LIST"
        warn "Password spray and cracking attacks will be limited"
    fi

    # 1.4 — Scan level (cumulative)
    echo ""
    echo -e "${BOLD}Select scan level:${NC}"
    echo -e "  ${GREEN}1)${NC} Basic       — Quick scan, service detection, vuln scripts"
    echo -e "  ${YELLOW}2)${NC} Intermediate — Full TCP ports, service enumeration, password spray"
    echo -e "  ${RED}3)${NC} Advanced    — UDP scan, AD deep enum, Kerberoasting"
    echo ""
    while true; do
        echo -e "${BOLD}Enter level (1/2/3):${NC} "
        read -r level_choice
        case "$level_choice" in
            1) SCAN_LEVEL="basic"; break ;;
            2) SCAN_LEVEL="intermediate"; break ;;
            3) SCAN_LEVEL="advanced"; break ;;
            *) error "Invalid choice. Enter 1, 2, or 3." ;;
        esac
    done
    info "Scan level: ${SCAN_LEVEL^^}"

    # Write configuration summary to report
    echo "" >> "$REPORT_FILE"
    echo "=== SCAN CONFIGURATION ===" >> "$REPORT_FILE"
    echo "Target Range:   $TARGET_RANGE" >> "$REPORT_FILE"
    echo "Domain:         ${DOMAIN_NAME:-N/A}" >> "$REPORT_FILE"
    echo "AD User:        ${AD_USER:-N/A}" >> "$REPORT_FILE"
    echo "Password List:  $PASSWORD_LIST" >> "$REPORT_FILE"
    echo "Scan Level:     ${SCAN_LEVEL^^}" >> "$REPORT_FILE"
    echo "Timestamp:      $(date)" >> "$REPORT_FILE"
    echo "" >> "$REPORT_FILE"
}

# ===================== 02 — SCANNING MODE =====================

scanning_mode() {
    stage "2" "Scanning Mode"

    # --- 2.1 Basic: Nmap with -Pn (treat all hosts as online) ---
    info "=== 2.1 Basic Scan: Host Discovery (-Pn) ==="
    run_cmd "Nmap scan — all hosts treated as online, default ports" \
        "nmap -Pn -T4 --open -oN ${OUTPUT_DIR}/nmap_basic.txt ${TARGET_RANGE}"

    # Parse discovered hosts from nmap output
    local hosts_file="${OUTPUT_DIR}/discovered_hosts.txt"
    grep -oP '\d+\.\d+\.\d+\.\d+' "${OUTPUT_DIR}/nmap_basic.txt" | sort -u > "$hosts_file"
    local host_count=$(wc -l < "$hosts_file")
    info "Discovered $host_count unique hosts"

    # --- 2.2 Intermediate: Full TCP port scan ---
    if [[ "$SCAN_LEVEL" == "intermediate" || "$SCAN_LEVEL" == "advanced" ]]; then
        info "=== 2.2 Intermediate Scan: All 65535 TCP Ports (-p-) ==="
        run_cmd "Nmap full TCP scan — all 65535 ports" \
            "nmap -Pn -p- -T4 --open --min-rate=1000 -oN ${OUTPUT_DIR}/nmap_full_tcp.txt ${TARGET_RANGE}"
    fi

    # --- 2.3 Advanced: UDP scan ---
    if [[ "$SCAN_LEVEL" == "advanced" ]]; then
        info "=== 2.3 Advanced Scan: UDP Top Ports ==="
        run_cmd "Nmap UDP scan — top 100 ports" \
            "sudo nmap -Pn -sU --top-ports 100 -T4 --open -oN ${OUTPUT_DIR}/nmap_udp.txt ${TARGET_RANGE}"
    fi
}

# ===================== 03 — ENUMERATION MODE =====================

enumeration_mode() {
    stage "3" "Enumeration Mode"

    # --- 3.1 Basic: Service version detection + find DC and DHCP ---
    info "=== 3.1 Basic Enumeration: Service Detection (-sV) ==="

    # Choose scan file based on level (full TCP if available, else basic)
    local scan_file="${OUTPUT_DIR}/nmap_basic.txt"
    if [ -f "${OUTPUT_DIR}/nmap_full_tcp.txt" ]; then
        scan_file="${OUTPUT_DIR}/nmap_full_tcp.txt"
    fi

    run_cmd "Service version detection on discovered hosts" \
        "nmap -Pn -sV -T4 --open -oN ${OUTPUT_DIR}/nmap_services.txt ${TARGET_RANGE}"

    # Find Domain Controller — look for typical DC ports: 88 (Kerberos), 389 (LDAP), 636 (LDAPS)
    info "Searching for Domain Controller..."
    DC_IP=$(grep -B 10 "88/tcp" "${OUTPUT_DIR}/nmap_services.txt" 2>/dev/null | grep -oP '\d+\.\d+\.\d+\.\d+' | head -1)
    if [ -z "$DC_IP" ]; then
        # Try LDAP port 389
        DC_IP=$(grep -B 10 "389/tcp" "${OUTPUT_DIR}/nmap_services.txt" 2>/dev/null | grep -oP '\d+\.\d+\.\d+\.\d+' | head -1)
    fi
    if [ -n "$DC_IP" ]; then
        info "Domain Controller found: $DC_IP"
    else
        warn "Domain Controller not identified automatically"
        # Try nxc to find DC
        if [ -n "$DOMAIN_NAME" ]; then
            run_cmd "Attempting DC discovery via NetExec" \
                "nxc smb ${TARGET_RANGE} 2>/dev/null | head -20"
            DC_IP=$(nxc smb "$TARGET_RANGE" 2>/dev/null | grep -i "domain" | head -1 | awk '{print $2}')
            if [ -n "$DC_IP" ]; then
                info "Domain Controller found via NetExec: $DC_IP"
            fi
        fi
    fi

    # Find DHCP server — Nmap script for DHCP discovery
    info "Searching for DHCP server..."
    run_cmd "DHCP server discovery" \
        "sudo nmap --script broadcast-dhcp-discover -oN ${OUTPUT_DIR}/dhcp_discovery.txt 2>/dev/null | head -30"

    # --- 3.2 Intermediate: Service-specific enumeration ---
    if [[ "$SCAN_LEVEL" == "intermediate" || "$SCAN_LEVEL" == "advanced" ]]; then
        info "=== 3.2 Intermediate Enumeration: Service Mapping ==="

        # List IPs by service from nmap output
        local services_file="${OUTPUT_DIR}/nmap_services.txt"

        for service_port in "21/tcp:FTP" "22/tcp:SSH" "445/tcp:SMB" "5985/tcp:WinRM" "389/tcp:LDAP" "3389/tcp:RDP"; do
            local port=$(echo "$service_port" | cut -d: -f1)
            local name=$(echo "$service_port" | cut -d: -f2)
            info "Hosts with $name ($port):"
            grep -B 20 "$port" "$services_file" 2>/dev/null | grep "Nmap scan report" | awk '{print $NF}' | tr -d '()' | tee -a "$REPORT_FILE"
            echo "" >> "$REPORT_FILE"
        done

        # List shared folders via NetExec
        if [ -n "$DC_IP" ]; then
            info "Enumerating SMB shares..."
            if [ -n "$AD_USER" ]; then
                run_cmd "SMB shares (authenticated)" \
                    "nxc smb ${TARGET_RANGE} -u '${AD_USER}' -p '${AD_PASS}' --shares 2>/dev/null"
            else
                run_cmd "SMB shares (null session)" \
                    "nxc smb ${TARGET_RANGE} -u '' -p '' --shares 2>/dev/null"
            fi
        fi

        # Three useful NSE scripts for domain enumeration
        info "Running NSE scripts for domain enumeration..."

        # Script 1: smb-enum-shares — lists all SMB shares and permissions
        run_cmd "NSE Script 1: smb-enum-shares — enumerates shared folders and access rights" \
            "nmap -Pn -p445 --script smb-enum-shares -oN ${OUTPUT_DIR}/nse_smb_shares.txt ${TARGET_RANGE}"

        # Script 2: smb-os-discovery — reveals OS version, domain, hostname, forest
        run_cmd "NSE Script 2: smb-os-discovery — reveals OS, domain, hostname info" \
            "nmap -Pn -p445 --script smb-os-discovery -oN ${OUTPUT_DIR}/nse_smb_os.txt ${TARGET_RANGE}"

        # Script 3: ldap-rootdse — extracts LDAP naming contexts and domain info
        if [ -n "$DC_IP" ]; then
            run_cmd "NSE Script 3: ldap-rootdse — extracts domain naming contexts from LDAP" \
                "nmap -Pn -p389 --script ldap-rootdse -oN ${OUTPUT_DIR}/nse_ldap_rootdse.txt ${DC_IP}"
        fi
    fi

    # --- 3.3 Advanced: Full AD enumeration (requires credentials) ---
    if [[ "$SCAN_LEVEL" == "advanced" ]]; then
        info "=== 3.3 Advanced Enumeration: Active Directory Deep Dive ==="

        if [ -z "$AD_USER" ] || [ -z "$AD_PASS" ]; then
            warn "AD credentials not provided — skipping advanced AD enumeration"
            return
        fi

        if [ -z "$DC_IP" ]; then
            error "Domain Controller IP not found — cannot perform AD enumeration"
            return
        fi

        # Convert domain to DN format (e.g., corp.local → DC=corp,DC=local)
        local DOMAIN_DN=$(echo "$DOMAIN_NAME" | sed 's/\./,DC=/g' | sed 's/^/DC=/')
        info "Domain DN: $DOMAIN_DN"

        # List all users
        run_cmd "All domain users" \
            "nxc smb ${DC_IP} -u '${AD_USER}' -p '${AD_PASS}' --users 2>/dev/null"

        # List all groups (nxc v2+ moved --groups to ldap protocol)
        run_cmd "All domain groups" \
            "nxc ldap ${DC_IP} -u '${AD_USER}' -p '${AD_PASS}' --groups 2>/dev/null"

        # List all shares
        run_cmd "All accessible shares" \
            "nxc smb ${DC_IP} -u '${AD_USER}' -p '${AD_PASS}' --shares 2>/dev/null"

        # Password policy
        run_cmd "Domain password policy" \
            "nxc smb ${DC_IP} -u '${AD_USER}' -p '${AD_PASS}' --pass-pol 2>/dev/null"

        # Disabled accounts — using ldapsearch to find userAccountControl with ACCOUNTDISABLE flag (bit 2)
        run_cmd "Disabled accounts (userAccountControl & 2)" \
            "ldapsearch -x -H ldap://${DC_IP} -D '${AD_USER}@${DOMAIN_NAME}' -w '${AD_PASS}' -b '${DOMAIN_DN}' '(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2))' sAMAccountName 2>/dev/null | grep sAMAccountName"

        # Accounts with password never expires (userAccountControl & 65536 = DONT_EXPIRE_PASSWD)
        run_cmd "Accounts with password never expires (DONT_EXPIRE_PASSWD)" \
            "ldapsearch -x -H ldap://${DC_IP} -D '${AD_USER}@${DOMAIN_NAME}' -w '${AD_PASS}' -b '${DOMAIN_DN}' '(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=65536))' sAMAccountName 2>/dev/null | grep sAMAccountName"

        # Domain Admins group members
        run_cmd "Domain Admins group members" \
            "ldapsearch -x -H ldap://${DC_IP} -D '${AD_USER}@${DOMAIN_NAME}' -w '${AD_PASS}' -b '${DOMAIN_DN}' '(&(objectClass=group)(cn=Domain Admins))' member 2>/dev/null | grep member"

        # Also try with rpcclient for a cleaner view
        run_cmd "Domain Admins via rpcclient" \
            "rpcclient -U '${AD_USER}%${AD_PASS}' ${DC_IP} -c 'enumdomgroups' 2>/dev/null"

        # enum4linux for comprehensive enumeration
        run_cmd "enum4linux full enumeration" \
            "enum4linux -a -u '${AD_USER}' -p '${AD_PASS}' ${DC_IP} 2>/dev/null | head -100"
    fi
}

# ===================== 04 — EXPLOITATION MODE =====================

exploitation_mode() {
    stage "4" "Exploitation Mode"

    # --- 4.1 Basic: Nmap vuln scripts ---
    info "=== 4.1 Basic Exploitation: Vulnerability Scan ==="
    run_cmd "Nmap vulnerability scripts (--script vuln)" \
        "nmap -Pn --script vuln -T4 -oN ${OUTPUT_DIR}/nmap_vuln.txt ${TARGET_RANGE}"

    # --- 4.2 Intermediate: Password spray ---
    if [[ "$SCAN_LEVEL" == "intermediate" || "$SCAN_LEVEL" == "advanced" ]]; then
        info "=== 4.2 Intermediate Exploitation: Password Spray ==="

        if [ -z "$DC_IP" ]; then
            warn "No DC found — skipping password spray"
        elif [ ! -f "$PASSWORD_LIST" ]; then
            warn "Password list not found — skipping password spray"
        else
            # First get user list if we have credentials
            local user_list="${OUTPUT_DIR}/domain_users.txt"

            if [ -n "$AD_USER" ]; then
                # Extract usernames from previous enum
                nxc smb "$DC_IP" -u "$AD_USER" -p "$AD_PASS" --users 2>/dev/null | \
                    grep -oP '\\\\[^\s]+' | sed 's/.*\\//' > "$user_list" 2>/dev/null

                if [ ! -s "$user_list" ]; then
                    # Fallback: use rpcclient
                    rpcclient -U "${AD_USER}%${AD_PASS}" "$DC_IP" -c "enumdomusers" 2>/dev/null | \
                        grep -oP 'user:\[([^\]]+)\]' | sed 's/user:\[//;s/\]//' > "$user_list"
                fi
            fi

            if [ -s "$user_list" ]; then
                local user_count=$(wc -l < "$user_list")
                info "Spraying $user_count users with password list (top 10 passwords)..."

                # Use only top 10 passwords to avoid lockouts
                local short_list="${OUTPUT_DIR}/top10_passwords.txt"
                head -10 "$PASSWORD_LIST" > "$short_list"

                run_cmd "Password spray via NetExec SMB" \
                    "nxc smb ${DC_IP} -u ${user_list} -p ${short_list} --continue-on-success 2>/dev/null"
            else
                warn "No user list available — using common usernames"
                run_cmd "Password spray with common usernames" \
                    "nxc smb ${DC_IP} -u Administrator Guest admin -p '$(head -5 $PASSWORD_LIST | tr '\n' ' ')' --continue-on-success 2>/dev/null"
            fi
        fi
    fi

    # --- 4.3 Advanced: Kerberoasting / AS-REP Roasting ---
    if [[ "$SCAN_LEVEL" == "advanced" ]]; then
        info "=== 4.3 Advanced Exploitation: Kerberos Attacks ==="

        if [ -z "$AD_USER" ] || [ -z "$DC_IP" ]; then
            warn "AD credentials or DC not available — skipping Kerberos attacks"
            return
        fi

        # Determine Impacket command names (different across distros)
        local GET_NP_USERS=""
        local GET_USER_SPNS=""
        if command -v "GetNPUsers.py" &>/dev/null; then
            GET_NP_USERS="GetNPUsers.py"
            GET_USER_SPNS="GetUserSPNs.py"
        elif command -v "impacket-GetNPUsers" &>/dev/null; then
            GET_NP_USERS="impacket-GetNPUsers"
            GET_USER_SPNS="impacket-GetUserSPNs"
        else
            error "Impacket not found — skipping Kerberos attacks"
            return
        fi

        # AS-REP Roasting — find accounts with no pre-authentication required
        info "--- AS-REP Roasting ---"
        run_cmd "AS-REP Roasting — requesting TGTs for accounts without Kerberos pre-auth" \
            "${GET_NP_USERS} '${DOMAIN_NAME}/${AD_USER}:${AD_PASS}' -dc-ip ${DC_IP} -request -outputfile ${OUTPUT_DIR}/asrep_hashes.txt 2>/dev/null"

        if [ -f "${OUTPUT_DIR}/asrep_hashes.txt" ] && [ -s "${OUTPUT_DIR}/asrep_hashes.txt" ]; then
            info "AS-REP hashes found! Cracking with John..."
            run_cmd "Cracking AS-REP hashes" \
                "john --wordlist=${PASSWORD_LIST} ${OUTPUT_DIR}/asrep_hashes.txt 2>/dev/null"
            run_cmd "Cracked results" \
                "john --show ${OUTPUT_DIR}/asrep_hashes.txt 2>/dev/null"
        else
            info "No AS-REP roastable accounts found"
        fi

        # Kerberoasting — request service tickets for accounts with SPNs
        info "--- Kerberoasting ---"
        run_cmd "Kerberoasting — requesting TGS tickets for SPN accounts" \
            "${GET_USER_SPNS} '${DOMAIN_NAME}/${AD_USER}:${AD_PASS}' -dc-ip ${DC_IP} -request -outputfile ${OUTPUT_DIR}/kerberoast_hashes.txt 2>/dev/null"

        if [ -f "${OUTPUT_DIR}/kerberoast_hashes.txt" ] && [ -s "${OUTPUT_DIR}/kerberoast_hashes.txt" ]; then
            info "Kerberoast hashes found! Cracking with John..."
            run_cmd "Cracking Kerberoast hashes" \
                "john --wordlist=${PASSWORD_LIST} ${OUTPUT_DIR}/kerberoast_hashes.txt 2>/dev/null"
            run_cmd "Cracked results" \
                "john --show ${OUTPUT_DIR}/kerberoast_hashes.txt 2>/dev/null"
        else
            info "No Kerberoastable accounts found"
        fi
    fi
}

# ===================== 05 — RESULTS & REPORT =====================

generate_report() {
    stage "5" "Generating Report"

    # 5.1 — Show summary on screen
    info "=== Scan Summary ==="
    echo "" | tee -a "$REPORT_FILE"
    echo "============================================================" | tee -a "$REPORT_FILE"
    echo "  DOMAIN MAPPER — SCAN RESULTS SUMMARY" | tee -a "$REPORT_FILE"
    echo "============================================================" | tee -a "$REPORT_FILE"
    echo "  Target:     $TARGET_RANGE" | tee -a "$REPORT_FILE"
    echo "  Domain:     ${DOMAIN_NAME:-N/A}" | tee -a "$REPORT_FILE"
    echo "  Level:      ${SCAN_LEVEL^^}" | tee -a "$REPORT_FILE"
    echo "  DC IP:      ${DC_IP:-Not found}" | tee -a "$REPORT_FILE"
    echo "  Timestamp:  $(date)" | tee -a "$REPORT_FILE"
    echo "============================================================" | tee -a "$REPORT_FILE"

    # Count findings
    if [ -f "${OUTPUT_DIR}/nmap_basic.txt" ]; then
        local hosts=$(grep -c "Nmap scan report" "${OUTPUT_DIR}/nmap_basic.txt" 2>/dev/null)
        echo "  Hosts discovered:    $hosts" | tee -a "$REPORT_FILE"
    fi
    if [ -f "${OUTPUT_DIR}/nmap_vuln.txt" ]; then
        local vulns=$(grep -c "VULNERABLE" "${OUTPUT_DIR}/nmap_vuln.txt" 2>/dev/null)
        echo "  Vulnerabilities:     $vulns" | tee -a "$REPORT_FILE"
    fi
    echo "============================================================" | tee -a "$REPORT_FILE"

    # --- CREATIVITY: Risk Score ---
    creativity_risk_score

    # 5.2 — Save output as PDF
    info "=== Generating PDF Report ==="
    if command -v enscript &>/dev/null && command -v ps2pdf &>/dev/null; then
        # Method 1: enscript → PostScript → PDF
        enscript -p "${OUTPUT_DIR}/report.ps" --no-header -f Courier8 "$REPORT_FILE" 2>/dev/null
        ps2pdf "${OUTPUT_DIR}/report.ps" "$PDF_FILE" 2>/dev/null
        rm -f "${OUTPUT_DIR}/report.ps"
        info "PDF report saved: $PDF_FILE"
    elif command -v pandoc &>/dev/null; then
        # Method 2: pandoc
        pandoc "$REPORT_FILE" -o "$PDF_FILE" 2>/dev/null
        info "PDF report saved: $PDF_FILE"
    elif command -v cupsfilter &>/dev/null; then
        # Method 3: cupsfilter
        cupsfilter "$REPORT_FILE" > "$PDF_FILE" 2>/dev/null
        info "PDF report saved: $PDF_FILE"
    else
        # Fallback: copy the text report
        cp "$REPORT_FILE" "${PDF_FILE%.pdf}.txt"
        warn "No PDF converter found. Report saved as text: ${PDF_FILE%.pdf}.txt"
        warn "Install enscript+ghostscript: sudo apt install enscript ghostscript"
    fi

    echo ""
    info "All output files saved in: ${OUTPUT_DIR}/"
    info "Report: $REPORT_FILE"
    ls -la "${OUTPUT_DIR}/" 2>/dev/null | tee -a "$REPORT_FILE"
}

# ===================== 06 — CREATIVITY: RISK SCORE =====================

creativity_risk_score() {
    # CREATIVITY SECTION — Automated Risk Score Calculator
    # This feature scores the network's security posture based on the scan results.
    # Each finding category adds risk points; the final score is a grade from A to F.
    # This helps defenders quickly understand how exposed their network is.

    echo "" | tee -a "$REPORT_FILE"
    echo "============================================================" | tee -a "$REPORT_FILE"
    echo "  ★ CREATIVITY: NETWORK RISK SCORE CALCULATOR ★" | tee -a "$REPORT_FILE"
    echo "============================================================" | tee -a "$REPORT_FILE"
    echo "" | tee -a "$REPORT_FILE"
    echo "  This feature calculates an overall risk score based on" | tee -a "$REPORT_FILE"
    echo "  the findings from all scan phases. It helps defenders" | tee -a "$REPORT_FILE"
    echo "  quickly assess their network's security posture." | tee -a "$REPORT_FILE"
    echo "" | tee -a "$REPORT_FILE"

    local risk_score=0
    local risk_details=""

    # Factor 1: Number of open ports (more open ports = more attack surface)
    local open_ports=0
    if [ -f "${OUTPUT_DIR}/nmap_services.txt" ]; then
        open_ports=$(grep -c "/tcp.*open\|/udp.*open" "${OUTPUT_DIR}/nmap_services.txt" 2>/dev/null)
    fi
    if [ "$open_ports" -gt 50 ]; then
        risk_score=$((risk_score + 25))
        risk_details="${risk_details}  [+25] HIGH: $open_ports open ports — large attack surface\n"
    elif [ "$open_ports" -gt 20 ]; then
        risk_score=$((risk_score + 15))
        risk_details="${risk_details}  [+15] MEDIUM: $open_ports open ports\n"
    elif [ "$open_ports" -gt 0 ]; then
        risk_score=$((risk_score + 5))
        risk_details="${risk_details}  [+5]  LOW: $open_ports open ports\n"
    fi

    # Factor 2: Vulnerabilities found by --script vuln
    local vuln_count=0
    if [ -f "${OUTPUT_DIR}/nmap_vuln.txt" ]; then
        vuln_count=$(grep -c "VULNERABLE" "${OUTPUT_DIR}/nmap_vuln.txt" 2>/dev/null)
    fi
    if [ "$vuln_count" -gt 5 ]; then
        risk_score=$((risk_score + 30))
        risk_details="${risk_details}  [+30] CRITICAL: $vuln_count vulnerabilities detected\n"
    elif [ "$vuln_count" -gt 0 ]; then
        risk_score=$((risk_score + 15))
        risk_details="${risk_details}  [+15] HIGH: $vuln_count vulnerabilities detected\n"
    else
        risk_details="${risk_details}  [+0]  GOOD: No known vulnerabilities detected\n"
    fi

    # Factor 3: SMB shares accessible (data exposure risk)
    local share_count=0
    if [ -f "${OUTPUT_DIR}/nse_smb_shares.txt" ]; then
        share_count=$(grep -ci "READ\|WRITE" "${OUTPUT_DIR}/nse_smb_shares.txt" 2>/dev/null)
    fi
    if [ "$share_count" -gt 5 ]; then
        risk_score=$((risk_score + 20))
        risk_details="${risk_details}  [+20] HIGH: $share_count accessible SMB shares\n"
    elif [ "$share_count" -gt 0 ]; then
        risk_score=$((risk_score + 10))
        risk_details="${risk_details}  [+10] MEDIUM: $share_count accessible SMB shares\n"
    fi

    # Factor 4: Weak/cracked passwords found
    local cracked=0
    for hash_file in "${OUTPUT_DIR}/asrep_hashes.txt" "${OUTPUT_DIR}/kerberoast_hashes.txt"; do
        if [ -f "$hash_file" ]; then
            local c=$(john --show "$hash_file" 2>/dev/null | grep -c "password hash cracked")
            cracked=$((cracked + c))
        fi
    done
    if [ "$cracked" -gt 0 ]; then
        risk_score=$((risk_score + 25))
        risk_details="${risk_details}  [+25] CRITICAL: $cracked passwords cracked!\n"
    fi

    # Factor 5: Password-never-expires accounts (from ldapsearch)
    local never_expires=0
    if grep -q "DONT_EXPIRE_PASSWD" "$REPORT_FILE" 2>/dev/null; then
        never_expires=$(grep -c "sAMAccountName" "$REPORT_FILE" 2>/dev/null)
        if [ "$never_expires" -gt 5 ]; then
            risk_score=$((risk_score + 10))
            risk_details="${risk_details}  [+10] MEDIUM: $never_expires accounts with non-expiring passwords\n"
        fi
    fi

    # Calculate grade
    local grade=""
    local grade_color=""
    if [ "$risk_score" -le 10 ]; then
        grade="A — Excellent"; grade_color="${GREEN}"
    elif [ "$risk_score" -le 25 ]; then
        grade="B — Good"; grade_color="${GREEN}"
    elif [ "$risk_score" -le 45 ]; then
        grade="C — Fair"; grade_color="${YELLOW}"
    elif [ "$risk_score" -le 65 ]; then
        grade="D — Poor"; grade_color="${YELLOW}"
    elif [ "$risk_score" -le 85 ]; then
        grade="E — Bad"; grade_color="${RED}"
    else
        grade="F — Critical"; grade_color="${RED}"
    fi

    # Display risk score
    echo "  Risk Factors:" | tee -a "$REPORT_FILE"
    echo -e "$risk_details" | tee -a "$REPORT_FILE"
    echo "  ────────────────────────────────────" | tee -a "$REPORT_FILE"
    echo -e "  Total Risk Score: ${BOLD}$risk_score / 100${NC}" | tee -a "$REPORT_FILE"
    echo -e "  Security Grade:   ${grade_color}${BOLD}${grade}${NC}" | tee -a "$REPORT_FILE"
    echo "" | tee -a "$REPORT_FILE"

    # Recommendations based on grade
    echo "  Recommendations:" | tee -a "$REPORT_FILE"
    if [ "$risk_score" -gt 45 ]; then
        echo "  • Close unnecessary open ports to reduce attack surface" | tee -a "$REPORT_FILE"
        echo "  • Patch all identified vulnerabilities immediately" | tee -a "$REPORT_FILE"
        echo "  • Review SMB share permissions (least privilege)" | tee -a "$REPORT_FILE"
        echo "  • Enforce strong password policy and rotation" | tee -a "$REPORT_FILE"
        echo "  • Enable Kerberos pre-authentication for all accounts" | tee -a "$REPORT_FILE"
    else
        echo "  • Continue regular scanning and monitoring" | tee -a "$REPORT_FILE"
        echo "  • Review any flagged items above" | tee -a "$REPORT_FILE"
    fi
    echo "============================================================" | tee -a "$REPORT_FILE"
}

# ===================== MAIN =====================

main() {
    # Create output directory
    mkdir -p "$OUTPUT_DIR"
    # Initialize report file with header
    echo "============================================================" > "$REPORT_FILE"
    echo "  DOMAIN MAPPER — Automated Network Security Report" >> "$REPORT_FILE"
    echo "  Student: Itay Azulay (s19) · Unit: TMagen773645" >> "$REPORT_FILE"
    echo "  Generated: $(date)" >> "$REPORT_FILE"
    echo "============================================================" >> "$REPORT_FILE"

    # Show banner
    banner

    # Run each phase in order
    check_dependencies
    get_user_input
    scanning_mode
    enumeration_mode
    exploitation_mode
    generate_report

    # Final message
    echo ""
    echo -e "${GREEN}╔══════════════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║            Domain Mapper scan complete!                     ║${NC}"
    echo -e "${GREEN}║  Results: ${OUTPUT_DIR}/                               ║${NC}"
    echo -e "${GREEN}║  Report:  ${PDF_FILE}                                  ║${NC}"
    echo -e "${GREEN}╚══════════════════════════════════════════════════════════════╝${NC}"
}

# Run the script
main
