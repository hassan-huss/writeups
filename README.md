# Security Write-ups

Hands-on write-ups from web-security labs and capture-the-flag machines, focused on
**web application security** and **offensive security**. Each one walks through the
vulnerability, how it was found and exploited, the impact, and — importantly — how to
fix it.

> **Scope / ethics:** Every target here is an intentionally vulnerable training
> environment (PortSwigger Web Security Academy, TryHackMe, Hack The Box) that I was
> authorized to attack. Nothing here was run against systems I did not have permission
> to test. The remediation sections are the point: breaking something is only useful if
> you can explain how to defend it.

**Author:** Hassan Al Hussein — Computer Engineering student, aspiring AppSec / web
penetration tester.
GitHub: [@hassan-huss](https://github.com/hassan-huss)

---

## Web application security

| Write-up | Platform | Key concepts |
|---|---|---|
| [CSRF with no defenses](portswigger/csrf-no-defenses.md) | PortSwigger Academy | Cross-Site Request Forgery, SameSite cookies, CSRF tokens |
| [Kitty](ctf/kitty.md) | CTF | SQL injection (auth bypass + UNION extraction), command injection via `X-Forwarded-For` |
| [Mindgames](ctf/mindgames.md) | TryHackMe | Server-side code execution (Python `eval`), Linux capability abuse (`cap_setuid`) |
| [Rabbit Store](ctf/rabbit-store.md) | TryHackMe | Mass assignment, IDOR, SSRF *(in progress)* |

## Offensive security / full machine compromises

| Write-up | Platform | Key concepts |
|---|---|---|
| [Fortress](ctf/fortress.md) | TryHackMe | Bytecode decompilation, SHA-1 collision auth bypass, restricted-shell escape, SUID shared-library hijack |

---

## Skills demonstrated

- **Web:** SQL injection, CSRF, SSRF, IDOR, mass assignment, server-side code execution
- **Recon & enumeration:** `nmap`, `ffuf`/`gobuster`, virtual-host discovery, source review
- **Exploitation:** crafting PoCs, UNION-based data extraction, command injection, reverse shells
- **Linux privilege escalation:** `sudo` misconfigurations, SUID binaries, writable shared libraries, Linux capabilities
- **Cryptography in practice:** SHA-1 chosen-prefix collisions, bytecode reversing
- **Reporting:** clear, reproducible steps with root-cause analysis and remediation
