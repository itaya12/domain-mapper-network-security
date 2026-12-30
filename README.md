# Domain Mapper

Active Directory network mapping and audit tool.

## What it does

Scans a domain network, enumerates AD users, groups and shares, tests for weak passwords, and saves a PDF report.

Three modes, each with three levels (Basic / Intermediate / Advanced):

| Mode | Basic | Intermediate | Advanced |
|------|-------|-------------|----------|
| **Scanning** | Nmap -Pn | All 65535 TCP ports | + UDP scan |
| **Enumeration** | Service detection, DC & DHCP discovery | FTP/SSH/SMB/WinRM/LDAP/RDP hosts, shares, NSE scripts | Full AD enum: users, groups, shares, password policy, Domain Admins |
| **Exploitation** | Nmap vuln scripts | Password spray | Kerberoasting / AS-REP Roasting + crack |

## Tools

Nmap, NetExec (CrackMapExec), enum4linux, rpcclient, ldapsearch, Impacket, John the Ripper, Bash

## Project report

See [Domain Mapper.pdf](Domain%20Mapper.pdf) for the full write-up with screenshots.

Code available on request.

## Course

Final project, Network Security (ZX305), Cyberium Simulator  
John Bryce (Matrix Group), Cohort 45
