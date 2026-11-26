---
name: network-infra
description: "Network and infrastructure penetration testing techniques including port scanning, service enumeration, protocol attacks, pivoting, and network exploitation."
when_to_use: "Use when testing internal networks, performing infrastructure assessments, scanning for open ports and services, or exploiting network-level vulnerabilities."
---

# Network & Infrastructure

## Basic Techniques
- Port scanning: `nmap -sV -O -A target`
- Banner grabbing: telnet, ncat, nmap scripts
- ARP scanning: `nmap -PR`
- Basic pivoting: SSH tunnels, proxychains

## Intermediate Techniques
- NSE scripting: `nmap --script=vuln`
- SMB enumeration: enum4linux, rpcclient
- SNMP enumeration: snmpwalk, snmpcheck
- LLMNR/NBT-NS poisoning: Responder
- SMB relay: ntlmrelayx
- IPv6 attacks: mitm6, RA flooding

## Advanced Techniques
- Protocol attacks: BGP, OSPF, VRRP manipulation
- DHCP spoofing/rogue DHCP
- VLAN hopping: double tagging
- DNS cache poisoning
- Kerberos relay attacks
- Multi-hop pivoting with stable tunnels

## Pro/Elite Techniques
- Custom protocol implants
- RF-based exfiltration (SDR)
- Acoustic/optical/thermal/power-line exfiltration
- Hardware implants: O.MG cable, LAN Turtle
- Firmware persistence
- Custom C2 through network protocols

## Tools
- nmap, masscan, unicornscan
- Responder, ntlmrelayx
- bettercap, mitm6
- chisel, ligolo, iodine
- Wireshark, tcpdump
- enum4linux, snmpwalk