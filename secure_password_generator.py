#!/usr/bin/env python3
"""
secure_password_generator.py — مولّد كلمات مرور عشوائية آمن.

لماذا secrets وليس random؟
- random مولّد شبه-عشوائي (Mersenne Twister) يمكن التنبؤ به إذا عُرفت بعض المخرجات.
- secrets يستخدم مولّداً عشوائياً معيارياً (CSPRNG) من نظام التشغيل — مناسب للأمان.

أمثلة:
    python secure_password_generator.py
    python secure_password_generator.py -l 20 -c 5 --exclude-ambiguous
    python secure_password_generator.py -l 12 --no-symbols
"""

import argparse
import secrets
import string
import sys
from typing import List

LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?/"

AMBIGUOUS = set("lI1O0o")


def build_pools(use_uppercase: bool, use_digits: bool, use_symbols: bool,
                exclude_ambiguous: bool):
    """إرجاع (قائمة الفئات المستخدمة، الأبجدية الكاملة)."""
    pools: List[str] = [LOWERCASE]
    if use_uppercase:
        pools.append(UPPERCASE)
    if use_digits:
        pools.append(DIGITS)
    if use_symbols:
        pools.append(SYMBOLS)

    if exclude_ambiguous:
        pools = ["".join(ch for ch in pool if ch not in AMBIGUOUS) for pool in pools]

    pools = [pool for pool in pools if pool]  # استبعاد الفئات الفارغة
    alphabet = "".join(pools)

    if not alphabet:
        raise ValueError("لا توجد أحرف متاحة؛ فعّل نوعاً واحداً على الأقل.")
    return pools, alphabet


def generate_password(length: int, pools: List[str], alphabet: str) -> str:
    """توليد كلمة مرور بطول محدد تضمن ظهور نوع واحد على الأقل من كل فئة."""
    if length < len(pools):
        raise ValueError(
            f"الطول يجب أن يكون ≥ {len(pools)} لضمان وجود كل الأنواع المختارة."
        )

    # 1) حرف واحد على الأقل من كل فئة (لضمان اجتياز سياسات كلمات المرور)
    chars = [secrets.choice(pool) for pool in pools]

    # 2) باقي الأحرف عشوائياً من الأبجدية الكاملة
    chars += [secrets.choice(alphabet) for _ in range(length - len(pools))]

    # 3) خلط آمن (حتى لا تكون الأحرف المضمونة في البداية)
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="secure_password_generator.py",
        description="مولّد كلمات مرور آمن باستخدام secrets (CSPRNG).",
    )
    parser.add_argument("-l", "--length", type=int, default=16,
                        help="طول كلمة المرور (افتراضي: 16)")
    parser.add_argument("-c", "--count", type=int, default=1,
                        help="عدد كلمات المرور المطلوب توليدها (افتراضي: 1)")
    parser.add_argument("--no-uppercase", action="store_true",
                        help="استبعاد الأحرف الكبيرة")
    parser.add_argument("--no-digits", action="store_true",
                        help="استبعاد الأرقام")
    parser.add_argument("--no-symbols", action="store_true",
                        help="استبعاد الرموز")
    parser.add_argument("--exclude-ambiguous", action="store_true",
                        help="استبعاد الأحرف المتشابهة (l, I, 1, O, 0, o)")
    args = parser.parse_args()

    if args.length < 8:
        print("[!] تنبيه: الطول أقل من 8 أحرف؛ لا يُنصح به.")
    if args.count < 1:
        print("[!] العدد يجب أن يكون ≥ 1.")
        sys.exit(1)

    try:
        pools, alphabet = build_pools(
            use_uppercase=not args.no_uppercase,
            use_digits=not args.no_digits,
            use_symbols=not args.no_symbols,
            exclude_ambiguous=args.exclude_ambiguous,
        )
        for _ in range(args.count):
            print(generate_password(args.length, pools, alphabet))
    except ValueError as exc:
        print(f"[!] {exc}")
        sys.exit(1)


if __name__ == "__main__":
    main()