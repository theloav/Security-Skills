---
name: initial-access
description: "Initial access techniques including phishing, credential harvesting, supply chain attacks, edge device exploitation, and valid account abuse for gaining foothold in target environments."
when_to_use: "Use when planning initial access for red team engagements, designing phishing campaigns, or testing perimeter security."
---

# Initial Access

## Basic Techniques
- Phishing emails (GoPhish)
- Credential harvesting pages
- Malicious attachments
- Macro-enabled documents
- Basic payload delivery
- USB drops

## Intermediate Techniques
- Advanced phishing with MFA bypass (Evilginx)
- OAuth consent phishing
- Device code phishing
- Pretexting and social engineering
- Supply chain basics (dependency confusion, typosquatting)
- Edge device exploitation (VPN, firewall)
- Valid account abuse
- Credential stuffing with auth
- Watering hole attacks

## Advanced Techniques
- Advanced phishing infrastructure (aged domains, SPF/DKIM/DMARC alignment)
- MFA bypass at scale (Evilginx2, Modlishka)
- OAuth abuse at depth
- Supply chain attacks (CI/CD, package managers, maintainer compromise)
- Edge device 0-day exploitation
- Physical intrusion at depth
- SEO poisoning and malvertising chains
- Custom phishing kit development
- Browser-in-the-browser attacks
- Deepfake/voice cloning for vishing

## Pro/Elite Techniques
- Supply chain 0-day (npm/pypi/CI)
- Building full adversary infrastructure for initial access
- Nation-state-level phishing (custom exploits, browser 0-days)
- Physical intrusion at depth (lock bypass, alarm bypass)
- Building full social engineering campaigns at scale
- Deepfake at scale
- Targeting specific individuals (executive protection bypass)

## Tools
- GoPhish, Evilginx2, Modlishka
- dependency-confusion scripts
- Custom phishing infrastructure
- Physical access tools