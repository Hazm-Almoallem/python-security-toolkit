#!/usr/bin/env python3
"""
file_crypto.py — أداة تشفير/فك تشفير الملفات باستخدام Fernet
(Fernet = AES-128-CBC للتشفير + HMAC-SHA256 للتحقق من السلامة).

الاستخدام:
    python file_crypto.py generate
    python file_crypto.py encrypt secret.txt
    python file_crypto.py decrypt secret.txt.enc

تنبيه 1: لا تشارك ملف secret.key ولا ترفعه إلى GitHub أبداً.
تنبيه 2: Fernet لا يدعم التشفير التدفقي (streaming)؛ الملف كامل يُحمَّل في
         الذاكرة. للملفات الكبيرة (>100MB) استخدم AES-GCM مع chunks.
"""

import argparse
import sys
from pathlib import Path
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken

DEFAULT_KEY_FILE = Path("secret.key")


def generate_key(key_file: Path) -> None:
    """توليد مفتاح جديد وحفظه بصلاحيات مقيدة (المالك فقط)."""
    if key_file.exists():
        print(f"[!] المفتاح موجود مسبقاً: {key_file} (لن يُستبدل)")
        return
    key = Fernet.generate_key()
    key_file.write_bytes(key)
    try:
        key_file.chmod(0o600)  # صلاحيات: المالك فقط على أنظمة Linux/macOS
    except OSError:
        pass
    print(f"[+] تم توليد المفتاح وحفظه في: {key_file}")


def load_key(key_file: Path) -> bytes:
    """قراءة المفتاح من الملف مع التحقق من سلامته قبل الاستخدام."""
    if not key_file.exists():
        print(f"[!] لم يتم العثور على المفتاح: {key_file}")
        print("    أنشئه أولاً: python file_crypto.py generate")
        sys.exit(1)
    if key_file.is_dir():
        print(f"[!] المسار مجلد وليس ملفاً: {key_file}")
        sys.exit(1)
    key = key_file.read_bytes()
    # التحقق من صلاحية المفتاح قبل استخدامه (يمنع traceback قبيح)
    try:
        Fernet(key)
    except (ValueError, TypeError):
        print("[!] ملف المفتاح تالف أو غير صالح.")
        print("    المفتاح الصحيح = 32 بايت urlsafe-base64.")
        print("    ولّد مفتاحاً جديداً بأمر: python file_crypto.py generate")
        sys.exit(1)
    return key


def _check_output(output: Path, force: bool) -> None:
    """منع الكتابة فوق ملف موجود دون إذن صريح."""
    if output.exists() and not force:
        print(f"[!] الملف الناتج موجود مسبقاً: {output}")
        print("    استخدم --force للكتابة فوقه.")
        sys.exit(1)


def encrypt_file(input_file: Path, key: bytes,
                 output: Optional[Path] = None, force: bool = False) -> None:
    if not input_file.is_file():
        print(f"[!] الملف غير موجود: {input_file}")
        sys.exit(1)

    output = output or input_file.with_suffix(input_file.suffix + ".enc")
    _check_output(output, force)

    encrypted = Fernet(key).encrypt(input_file.read_bytes())
    output.write_bytes(encrypted)
    print(f"[+] تم التشفير: {input_file} -> {output} ({len(encrypted)} بايت)")


def decrypt_file(input_file: Path, key: bytes,
                 output: Optional[Path] = None, force: bool = False) -> None:
    if not input_file.is_file():
        print(f"[!] الملف غير موجود: {input_file}")
        sys.exit(1)

    if output is None:
        output = (input_file.with_suffix("") if input_file.suffix == ".enc"
                  else input_file.with_name(input_file.name + ".dec"))
    _check_output(output, force)

    try:
        decrypted = Fernet(key).decrypt(input_file.read_bytes())
    except InvalidToken:
        print("[!] فشل فك التشفير: المفتاح خاطئ أو الملف تالف/معدَّل.")
        sys.exit(1)

    output.write_bytes(decrypted)
    print(f"[+] تم فك التشفير: {input_file} -> {output} ({len(decrypted)} بايت)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="file_crypto.py",
        description="تشفير وفك تشفير الملفات باستخدام Fernet (AES + HMAC).",
    )
    parser.add_argument("--key-file", type=Path, default=DEFAULT_KEY_FILE,
                        help=f"مسار ملف المفتاح (افتراضي: {DEFAULT_KEY_FILE})")

    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("generate", help="توليد مفتاح جديد")

    p_enc = sub.add_parser("encrypt", help="تشفير ملف")
    p_enc.add_argument("file", type=Path, help="الملف المراد تشفيره")
    p_enc.add_argument("-o", "--output", type=Path,
                       help="الملف الناتج (افتراضي: <file>.enc)")
    p_enc.add_argument("-f", "--force", action="store_true",
                       help="الكتابة فوق الملف الناتج إن وُجد")

    p_dec = sub.add_parser("decrypt", help="فك تشفير ملف")
    p_dec.add_argument("file", type=Path, help="ملف .enc المراد فك تشفيره")
    p_dec.add_argument("-o", "--output", type=Path,
                       help="الملف الناتج (افتراضي: إزالة .enc)")
    p_dec.add_argument("-f", "--force", action="store_true",
                       help="الكتابة فوق الملف الناتج إن وُجد")

    return parser


def main() -> None:
    args = build_parser().parse_args()

    if args.command == "generate":
        generate_key(args.key_file)
        return

    key = load_key(args.key_file)

    if args.command == "encrypt":
        encrypt_file(args.file, key, args.output, args.force)
    else:  # decrypt
        decrypt_file(args.file, key, args.output, args.force)


if __name__ == "__main__":
    main()