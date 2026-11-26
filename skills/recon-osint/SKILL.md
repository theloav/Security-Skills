---
name: recon-osint
description: "Reconnaissance and OSINT techniques for mapping an organization's attack surface. Covers passive and active reconnaissance, subdomain enumeration, technology detection, and information gathering."
when_to_use: "Use when starting a security assessment, mapping an organization's attack surface, gathering intelligence about targets, or performing reconnaissance before exploitation."
---

# Recon & OSINT

## Basic Techniques
- Domain WHOIS lookup: `whois domain.com`
- DNS enumeration: `dig domain.com`, `nslookup`, `host`
- Subdomain enumeration: subfinder, gobuster dns
- Technology detection: Wappalyzer, builtwith.com
- Search engine reconnaissance: Google dorking

## Intermediate Techniques
- ASN enumeration: `asnmap`, bgp.he.net
- Subdomain takeover: subjack, nuclei templates
- GitHub reconnaissance: GitLeaks, TruffleHog, repo enumeration
- Certificate transparency: crt.sh, certstream
- Breach data correlation: HIBP, DeHashed

## Advanced Techniques
- Passive DNS at scale: SecurityTrails, PassiveTotal
- BGP hijack recon: BGPTools, RIPE DB
- JARM fingerprinting: TLS fingerprinting at scale
- Cloud storage enumeration: bucket-stream
- OSINT automation: SpiderFoot, Maltego, recon-ng
- Attack surface management: Amass, ProjectDiscovery suite

## Pro/Elite Techniques
- Custom scrapers with rotation
- LLM-assisted OSINT correlation
- Third-party supply chain mapping
- Infrastructure attribution
- Zero-footprint passive-only recon
- Continuous monitoring pipelines

## Tools
- subfinder, Amass, gobuster, ffuf, nuclei
- Maltego, SpiderFoot, recon-ng
- GitLeaks, TruffleHog
- crt.sh, certstream, SecurityTrails
- Wappalyzer, builtwith.com
- Shodan, Censys