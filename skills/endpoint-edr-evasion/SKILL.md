---
name: endpoint-edr-evasion
description: "Endpoint security testing and EDR evasion techniques including process injection, shellcode loaders, AMSI bypass, syscall techniques, and malware development."
when_to_use: "Use when testing endpoint detection, bypassing AV/EDR solutions, developing malware for security assessments, or performing EDR evasion research."
---

# Endpoint / EDR Evasion / Malware Dev

## Basic Techniques
- msfvenom payload generation
- Basic shellcode execution
- Simple AV evasion (encoding, obfuscation)
- LOLBins usage
- PowerShell basics

## Intermediate Techniques
- Custom shellcode loaders (C, C++, C#, Go, Rust)
- Direct syscalls (Hell's Gate)
- AMSI bypass
- Process injection (CreateRemoteThread, APC)
- Process hollowing, DLL injection
- Reflective DLL loading
- Shellcode encryption
- AV/EDR fingerprinting and evasion
- Cobalt Strike/Sliver/Mythic operations

## Advanced Techniques
- Indirect syscalls: Halo's Gate, Tartarus Gate, FreshyCalls
- Module stomping, process herpaderping
- Callback-based execution (EnumFonts, CreateTimerQueueTimer)
- Sleep obfuscation (Ekko, Foliage, Cronos)
- EDR hook analysis and bypass
- Custom C2 development
- Syscall address randomization
- Stack/call stack spoofing
- Kernel-level evasion, driver development
- BYOVD (Bring Your Own Vulnerable Driver)

## Pro/Elite Techniques
- EDR 0-day bypass research
- Kernel 0-day exploitation
- Hypervisor-based evasion
- Hardware-assisted evasion (VT-x, SGX)
- Firmware implants, UEFI bootkits
- Building custom C2 frameworks from scratch
- Windows internals deep-dive
- Building implants that survive reimaging
- Building a team's offensive tooling from scratch

## Tools
- Sliver, Havoc, Mythic, Cobalt Strike
- msfvenom, shellcode loader templates
- Process Hacker, Sysinternals
- x64dbg, IDA Pro, Ghidra