---
name: linux-macos-priv
description: "Linux and macOS post-exploitation and privilege escalation including SUID abuse, sudo misconfigurations, kernel exploits, container escapes, and persistence mechanisms."
when_to_use: "Use when performing privilege escalation on Linux/macOS systems, container escape testing, or post-exploitation on Unix-like platforms."
---

# Linux / macOS Post-Exploitation

## Basic Techniques
- SUID/SGID file enumeration and exploitation
- Sudo misconfiguration: `sudo -l` analysis
- Cron job abuse
- Linux capabilities abuse
- SSH key theft
- Kernel exploit basics: Dirty Pipe, PwnKit

## Intermediate Techniques
- PATH/LD_PRELOAD/LD_LIBRARY_PATH abuse
- Wildcard injection in scripts
- NFS no_root_squash exploitation
- Docker socket escape
- Privileged container escape
- macOS TCC bypass
- launchd persistence
- Gatekeeper bypass

## Advanced Techniques
- Linux kernel exploitation
- eBPF-based attacks
- Container escape chains (runc, cgroup v2)
- Kubernetes attacks: RBAC, etcd, kubelet API
- macOS XPC exploitation
- Endpoint Security bypass
- Secure Boot bypass
- Custom rootkit development

## Pro/Elite Techniques
- Linux/macOS 0-day research
- Custom kernel rootkits
- eBPF rootkits
- Firmware attacks
- DMA/Thunderbolt attacks
- Package manager supply chain attacks
- Custom container escape exploits

## Tools
- linpeas, linenum, linux-smart-enumeration
- DirtyPipe, PwnKit exploits
- kubectl, k8s-exploit tools
- macOS TCC bypass tools