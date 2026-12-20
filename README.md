[![CI](https://github.com/Hazm-Almoallem/python-security-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/Hazm-Almoallem/python-security-toolkit/actions/workflows/ci.yml)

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
```

## Requirements

- Python 3.9+
- `cryptography` (only for `file_crypto.py`)

```bash
pip install -r requirements.txt
```

## Usage

### 1. File Crypto
```bash
python file_crypto.py generate
python file_crypto.py encrypt notes.txt          # -> notes.txt.enc
python file_crypto.py decrypt notes.txt.enc      # -> notes.txt
```

### 2. Password Strength Checker
```bash
python password_strength_checker.py
python password_strength_checker.py --show-hash
```

`--show-hash` now also demonstrates **verification** using `hmac.compare_digest`
(timing-safe comparison), so you can see the full store → verify cycle, not just
the hash.

### 3. Secure Password Generator
```bash
python secure_password_generator.py
python secure_password_generator.py -l 20 -c 5 --exclude-ambiguous
```

### 4. Port Scanner
```bash
python port_scanner.py 127.0.0.1
python port_scanner.py scanme.nmap.org -p 22,80,443
python port_scanner.py 192.168.1.1 -p 1-1024 -w 200 -t 0.5
```

### 5. Phishing URL Checker
```bash
python phishing_url_checker.py "http://paypal-login-verify.xyz/account"
python phishing_url_checker.py "https://www.google.com"
python phishing_url_checker.py -f urls.txt --no-color
```

## Security Notes

- **Never commit `secret.key` or `*.enc` files.** They are listed in `.gitignore`.
- `hashlib.sha256` alone is **not** suitable for storing passwords. Use a slow KDF
  with a random salt (PBKDF2, bcrypt, or Argon2). The checker demonstrates
  PBKDF2-HMAC-SHA256 **and** verification via `hmac.compare_digest` to resist
  timing attacks.
- `secrets` is used instead of `random` for password generation because `random`
  is predictable.
- `file_crypto.py` uses Fernet, which does **not** support streaming encryption;
  the whole file is loaded into memory. For very large files (>100 MB) use a
  chunked AES-GCM approach instead.
- `port_scanner.py` currently supports **IPv4 only** (`AF_INET`). Each port is
  probed with a fresh socket (TCP connect requires it), so scanning all 65,535
  ports means thousands of connections — tune `-w` and `-t` accordingly.
- **Legal disclaimer:** `port_scanner.py` is for educational use only. Only scan
  systems you own or have explicit permission to test (e.g., `127.0.0.1`,
  TryHackMe, HackTheBox).
- **Heuristic disclaimer:** `phishing_url_checker.py` is a local heuristic helper.
  A "low risk" verdict does **not** guarantee safety; always verify with a trusted
  reputation service before clicking unknown links. Legitimate long URLs may be
  flagged as "suspicious" by design — treat the score as a hint, not a verdict.

## Skills Demonstrated

Python · CLI design (`argparse`) · Cryptography (`Fernet`, PBKDF2) ·
Timing-safe comparison (`hmac.compare_digest`) · Regular expressions ·
Secure randomness (`secrets`) · Networking (`socket`) · Concurrency
(`ThreadPoolExecutor`) · URL parsing (`urllib.parse`) · Heuristic scoring ·
Error handling · Graceful `KeyboardInterrupt` handling

## License

MIT — see [LICENSE](LICENSE).
