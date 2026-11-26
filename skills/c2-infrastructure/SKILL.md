---
name: c2-infrastructure
description: "Command and control infrastructure design and operation including C2 frameworks, redirectors, domain fronting, infrastructure separation, and opsec-hardened C2 architectures."
when_to_use: "Use when setting up C2 infrastructure for red team engagements, designing redirector chains, or building opsec-hardened command and control architectures."
---

# C2 & Infrastructure

## Basic Techniques
- Metasploit handler setup
- Basic Sliver/Havoc/Mythic configuration
- SSH tunneling for C2
- Simple redirectors

## Intermediate Techniques
- Malleable C2 profile design
- Multi-tier redirector architecture (Apache mod_rewrite)
- Domain fronting
- C2 over HTTPS, DNS, ICMP, SMB
- Jitter/sleep tuning for detection evasion
- Infrastructure separation
- Phishing server setup (GoPhish)
- SMTP infrastructure (SPF/DKIM/DMARC)

## Advanced Techniques
- Custom C2 protocol design
- C2 over SaaS APIs (Teams, Notion, O365)
- JA3/JA4 TLS fingerprint evasion
- C2 over DNS-over-HTTPS
- C2 traffic shaping to match baseline
- Infrastructure automation (Terraform/Ansible)
- Opsec-hardened infrastructure (separate providers, ASNs)
- Burn detection and kill-switch design
- C2 resilience (fallback channels, P2P)

## Pro/Elite Techniques
- Custom C2 protocol research
- Covert channel research (RF, acoustic, optical)
- Building full red team infrastructure from scratch
- C2 that survives nation-state-level detection
- Attribution avoidance at depth
- Building a team's C2 platform
- C2 over novel channels (satellite, IoT)

## Tools
- Sliver, Havoc, Mythic, Cobalt Strike
- Apache mod_rewrite, Cloudflare Workers
- Terraform, Ansible
- GoPhish
- iodine, dnscat2