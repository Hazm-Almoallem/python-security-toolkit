#!/usr/bin/env python3
"""
password_strength_checker.py — تقييم قوة كلمة المرور مع نصائح تحسين،
وعرض مثال على التخزين الآمن والتحقق منه (PBKDF2-HMAC-SHA256 + Salt عشوائي).

ملاحظة أمنية مهمة:
- SHA-256 وحده سريع جداً وغير مناسب لتخزين كلمات المرور (سهل الكسر بالقواميس).
- الحل الصحيح: دالة بطيئة + Salt عشوائي (PBKDF2 / bcrypt / Argon2).
- في المشاريع الحقيقية يُفضَّل argon2-cffi أو bcrypt؛ هنا نستخدم PBKDF2 من المكتبة القياسية.
- تنبيه: خيار --password يترك كلمة المرور في سجل الطرفية وفي قائمة العمليات (ps).
  استخدمه للاختبار فقط، أو استعمل الإدخال المخفي (الافتراضي).
"""

import argparse
import getpass
import hashlib
import hmac
import os
import re
import sys

COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "admin", "letmein",
    "welcome", "iloveyou", "abc123", "111111", "000000", "monkey",
    "dragon", "sunshine", "princess", "football",
}

# يشمل المسافة لأن عبارات المرور (passphrases) الطويلة قد تحتويها
SPECIAL_RE = re.compile(r"[!@#$%^&*(),.?\":{}|<>_\-+=\[\]/\\;'`~ ]")

MAX_SCORE = 8


def has_common_sequence(password: str) -> bool:
    """هل تحتوي كلمة المرور على تسلسل شائع من 3 أحرف؟ (abc, 123, qwe...)"""
    lowered = password.lower()
    sequences = [
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
    ]
    for seq in sequences:
        for i in range(len(seq) - 2):
            if seq[i:i + 3] in lowered:
                return True
    return False


def check_password_strength(password: str):
    """إرجاع (التقييم، النتيجة من 8، قائمة نصائح)."""
    score = 0
    feedback = []

    # 1) الطول (حتى 4 نقاط)
    length = len(password)
    if length >= 20:
        score += 4
    elif length >= 16:
        score += 3
    elif length >= 12:
        score += 2
    elif length >= 8:
        score += 1
    else:
        feedback.append("كلمة المرور قصيرة جداً (يفضل 12 حرفاً على الأقل).")

    # 2) أنواع الأحرف (نقطة لكل نوع)
    classes = 0
    if re.search(r"[a-z]", password):
        score += 1
        classes += 1
    else:
        feedback.append("أضف أحرفاً صغيرة (a-z).")

    if re.search(r"[A-Z]", password):
        score += 1
        classes += 1
    else:
        feedback.append("أضف أحرفاً كبيرة (A-Z).")

    if re.search(r"\d", password):
        score += 1
        classes += 1
    else:
        feedback.append("أضف أرقاماً (0-9).")

    if SPECIAL_RE.search(password):
        score += 1
        classes += 1
    else:
        feedback.append("أضف رموزاً خاصة (مثل !@#$%).")

    if classes <= 1:
        feedback.append("استخدم مزيجاً من أنواع مختلفة من الأحرف، لا نوعاً واحداً فقط.")

    # 3) أنماط ضعيفة (خصم نقاط)
    if re.search(r"(.)\1{2,}", password):
        score -= 1
        feedback.append("تجنب تكرار نفس الحرف عدة مرات متتالية (مثل aaa).")

    if has_common_sequence(password):
        score -= 1
        feedback.append("تجنب التسلسلات الشائعة (مثل abc أو 123 أو qwe).")

    # 4) قواعد حاسمة
    if password.lower() in COMMON_PASSWORDS:
        score = 0
        feedback = ["كلمة المرور هذه شائعة جداً وسهلة التخمين!"]
    elif classes <= 1:
        score = min(score, 2)  # نوع واحد من الأحرف = ضعيفة مهما كان الطول

    score = max(0, min(score, MAX_SCORE))

    if score >= 7:
        strength = "قوية جداً"
    elif score >= 6:
        strength = "قوية"
    elif score >= 3:
        strength = "متوسطة"
    else:
        strength = "ضعيفة"

    return strength, score, feedback


def hash_password_pbkdf2(password: str, iterations: int = 600_000) -> str:
    """
    مثال تعليمي على تخزين آمن:
    PBKDF2-HMAC-SHA256 + Salt عشوائي (16 بايت).
    الصيغة الناتجة: pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>
    """
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password_pbkdf2(password: str, stored: str) -> bool:
    """
    التحقق من كلمة مرور مقابل سلسلة مخزّنة بالصيغة:
        pbkdf2_sha256$<iterations>$<salt_hex>$<hash_hex>
    يستخدم hmac.compare_digest لمقاومة هجمات التوقيت (timing attacks).
    """
    try:
        algo, iter_s, salt_hex, hash_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_s)
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except (ValueError, AttributeError):
        return False

    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return hmac.compare_digest(dk, expected)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="تقييم قوة كلمة مرور + مثال على تخزين آمن (PBKDF2 + Salt).",
    )
    parser.add_argument("--password",
                        help="كلمة المرور مباشرة (للاختبار فقط؛ تظهر في سجل الطرفية)")
    parser.add_argument("--show-hash", action="store_true",
                        help="عرض مثال على تخزين آمن والتحقق منه")
    args = parser.parse_args()

    if args.password is not None:
        password = args.password
    else:
        password = getpass.getpass("أدخل كلمة المرور للتحقق من قوتها: ")
        confirm = getpass.getpass("أعد إدخال كلمة المرور للتأكيد: ")
        if password != confirm:
            print("[!] كلمتا المرور غير متطابقتين.")
            sys.exit(1)

    strength, score, tips = check_password_strength(password)

    print(f"\nالتقييم: {strength}  (النتيجة: {score}/{MAX_SCORE})")
    if tips:
        print("نصائح للتحسين:")
        for tip in tips:
            print(f" - {tip}")
    else:
        print("ممتاز! لا توجد ملاحظات.")

    if args.show_hash:
        stored = hash_password_pbkdf2(password)
        print("\nمثال على تخزين آمن (PBKDF2-HMAC-SHA256 + Salt عشوائي):")
        print(stored)
        print("\nالتحقق:")
        print(f"  - بكلمة المرور الصحيحة: {verify_password_pbkdf2(password, stored)}")
        print(f"  - بكلمة خاطئة:          {verify_password_pbkdf2(password + 'x', stored)}")
        print("\nملاحظة: الناتج يتغير في كل مرة بسبب الـ Salt العشوائي —")
        print("        وهذه ميزة أمنية وليست خطأً.")


if __name__ == "__main__":
    main()