---
name: cryptography-attacks
description: "Cryptographic attack techniques including hash cracking, padding oracles, side-channel attacks, weak cipher exploitation, and protocol-level crypto attacks."
when_to_use: "Use when analyzing cryptographic implementations, testing for weak encryption, or performing cryptanalysis attacks."
---

# Cryptography Attacks

## Basic Techniques
- Hash cracking: hashcat, john the ripper
- Basic cryptanalysis
- Weak TLS configuration testing
- Common cipher weaknesses

## Intermediate Techniques
- Padding oracle attacks
- Length extension attacks
- Hash collision basics
- Weak random number exploitation
- ECB/CBC block cipher attacks
- TLS downgrade attacks
- Certificate attacks (self-signed, expired, mismatched)
- Key reuse attacks
- Nonce reuse attacks

## Advanced Techniques
- Advanced cryptanalysis
- Side-channel attacks (timing, power, EM)
- Fault attacks
- Lattice attacks on RSA
- Building custom crypto exploits
- TLS 1.3 attacks
- Protocol-level crypto attacks
- Hash function attacks
- Block cipher attacks
- Stream cipher attacks
- PRNG attacks
- RSA attacks (factorization, Wiener's)
- Elliptic curve attacks

## Pro/Elite Techniques
- Crypto 0-day research
- Building custom cryptanalysis tooling
- Contributing to crypto research
- Designing new crypto primitives
- Proving security of crypto schemes
- Breaking standardized crypto
- Crypto hardware attacks
- Crypto side-channel at silicon level
- Crypto fault injection at silicon level

## Tools
- hashcat, john the ripper
- openssl
- Wireshark (crypto analysis)
- Custom Python scripts
- SageMath, PARI/GP
- CTF crypto tools