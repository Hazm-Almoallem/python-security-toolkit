**Languages:** [English](README.md) | [العربية](README.ar.md)

# Python Security Toolkit

A small collection of beginner-friendly Python tools for everyday security tasks:
file encryption, password evaluation, secure password generation, TCP port
scanning, and heuristic phishing URL checking.

> Built as a learning portfolio project. Use responsibly.

## Tools

| Tool | File | Purpose |
|---|---|---|
| File Crypto | `file_crypto.py` | Encrypt/decrypt files with Fernet (AES-128-CBC + HMAC-SHA256) |
| Password Strength Checker | `password_strength_checker.py` | Score a password, get improvement tips, and see a safe PBKDF2 hashing + verification example |
| Secure Password Generator | `secure_password_generator.py` | Generate random passwords with `secrets` (CSPRNG) |
| Port Scanner | `port_scanner.py` | Scan TCP ports with `socket` + `ThreadPoolExecutor` |
| Phishing URL Checker | `phishing_url_checker.py` | Offline heuristic check for phishing-like URL patterns |

## Quick Start

```bash
git clone https://github.com/Hazm-Almoallem/python-security-toolkit.git
cd python-security-toolkit
pip install -r requirements.txt

# Try the tools:
python secure_password_generator.py -l 20 -c 3
python password_strength_checker.py --show-hash
python phishing_url_checker.py "http://paypal-login-verify.xyz/account"
python port_scanner.py 127.0.0.1

## Requirements

- Python 3.9+
- `cryptography` (only for `file_crypto.py`)

```bash
pip install -r requirements.txt
