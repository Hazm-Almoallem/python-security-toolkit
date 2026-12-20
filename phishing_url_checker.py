#!/usr/bin/env python3
"""
phishing_url_checker.py — كاشف روابط تصيد إرشادي (Heuristic) يعمل محلياً.

لا يُجري أي طلبات شبكة ولا يعتمد على خدمات سمعة خارجية؛ يعتمد على تحليل
المكوّنات البنيوية للرابط ومؤشرات شائعة (طول الرابط، عدد النطاقات الفرعية،
استخدام IP بدل نطاق، وجود @، نطاقات عليا مشبوهة، مختصرات روابط، كلمات
مفتاحية، punycode/IDN، امتدادات خطرَة، منافذ غير معتادة، مخططات خطرة...).

تنبيه: أداة مساعدة تعليمية — التقييم "منخفض الخطورة" لا يضمن السلامة،
ولا يغني عن فحص متقدم أو خدمات تحقق من السمعة.

أمثلة:
    python phishing_url_checker.py "http://paypal-login-verify.xyz/account"
    python phishing_url_checker.py -f urls.txt
    python phishing_url_checker.py "https://www.google.com" --no-color
"""

import argparse
import re
import sys
from pathlib import Path
from typing import List, Tuple
from urllib.parse import urlparse

# ---------------------- قوائم المؤشرات ----------------------

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq",
    "work", "click", "country", "stream", "download", "racing",
    "review", "science", "party", "gdn", "kim", "men", "loan",
    "date", "faith", "accountant", "cricket", "win", "bid",
    "quest", "cam", "rest", "bar", "monster", "cyou",
}

SHORTENERS = {
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
    "lnkd.in", "trib.al", "soo.gd", "s.id",
}

SUSPICIOUS_KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "account",
    "secure", "update", "bank", "banking", "confirm", "paypal",
    "password", "reset", "wallet", "crypto", "free", "bonus",
    "urgent", "alert", "suspended", "unlock", "authorize",
    "billing", "invoice", "recovery", "support", "helpdesk",
)

DANGEROUS_EXT = {
    ".exe", ".scr", ".bat", ".cmd", ".msi", ".jar", ".js", ".vbs",
    ".ps1", ".zip", ".rar", ".7z", ".apk",
}

DANGEROUS_SCHEMES = {"ftp", "file", "javascript", "data", "vbscript"}

IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
NON_ASCII_RE = re.compile(r"[^\x00-\x7F]")
SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


# ---------------------- ألوان الطرفية ----------------------
class Colors:
    RED = "\033[91m"
    YELLOW = "\033[93m"
    GREEN = "\033[92m"
    CYAN = "\033[96m"
    RESET = "\033[0m"
    ENABLED = True

    @classmethod
    def c(cls, code: str, text: str) -> str:
        return f"{code}{text}{cls.RESET}" if cls.ENABLED else text


# ---------------------- دوال التحليل ----------------------
def parse(url: str):
    """تحليل الرابط مع التعامل الصحيح مع المخططات التي لا تحتوي على '//'
    (مثل mailto:user@example.com و javascript:alert(1))."""
    if "://" in url:
        return urlparse(url)
    if SCHEME_RE.match(url):
        return urlparse(url)  # مخطط بدون // — لا نضيف http://
    return urlparse("http://" + url)


def _score_length(url: str) -> Tuple[int, str]:
    n = len(url)
    if n > 100:
        return 3, f"طول الرابط كبير جداً ({n} حرفاً)"
    if n > 75:
        return 2, f"طول الرابط كبير ({n} حرفاً)"
    return 0, ""


def _score_ip(hostname: str) -> Tuple[int, str]:
    if IP_RE.match(hostname or ""):
        return 3, "المضيف عنوان IP مباشر بدلاً من اسم نطاق"
    return 0, ""


def _score_at_sign(url: str, parsed) -> Tuple[int, str]:
    """فحص @ في الـ netloc فقط (حيث يُستخدم للتمويه)، لا في كامل الرابط
    حتى لا يُطلق إنذاراً كاذباً على mailto:user@example.com."""
    if "@" in (parsed.netloc or ""):
        return 2, "وجود رمز @ في النطاق (قد يُخفي النطاق الحقيقي)"
    return 0, ""


def _score_subdomains(hostname: str) -> Tuple[int, str]:
    if not hostname:
        return 0, ""
    parts = [p for p in hostname.split(".") if p]
    sub = max(0, len(parts) - 2)
    if sub >= 4:
        return 2, f"عدد كبير من النطاقات الفرعية ({sub})"
    if sub == 3:
        return 1, f"عدد غير مألوف من النطاقات الفرعية ({sub})"
    return 0, ""


def _score_scheme(parsed) -> Tuple[int, str]:
    scheme = (parsed.scheme or "").lower()
    if scheme in DANGEROUS_SCHEMES:
        return 3, f"مخطط خطِر: {scheme}://"
    if scheme != "https":
        return 1, f"الاتصال غير مشفّر ({scheme} بدلاً من https)"
    return 0, ""


def _score_port(parsed) -> Tuple[int, str]:
    try:
        port = parsed.port
    except ValueError:
        return 1, "رقم منفذ غير صالح"
    if port and port not in (80, 443):
        return 1, f"منفذ غير معتاد ({port})"
    return 0, ""


def _score_double_slash(path: str) -> Tuple[int, str]:
    if "//" in (path or ""):
        return 1, "وجود '//' داخل المسار"
    return 0, ""


def _score_tld(hostname: str) -> Tuple[int, str]:
    if not hostname:
        return 0, ""
    tld = hostname.rsplit(".", 1)[-1].lower()
    if tld in SUSPICIOUS_TLDS:
        return 2, f"نطاق علوي (TLD) شائع في هجمات التصيد: .{tld}"
    return 0, ""


def _score_shortener(hostname: str) -> Tuple[int, str]:
    h = (hostname or "").lower()
    if h in SHORTENERS or any(h.endswith("." + s) for s in SHORTENERS):
        return 2, "مختصر روابط (يخفي الوجهة النهائية)"
    return 0, ""


def _score_keywords(url: str) -> Tuple[int, str]:
    lowered = url.lower()
    hits = sorted({kw for kw in SUSPICIOUS_KEYWORDS if kw in lowered})
    if len(hits) >= 3:
        return 2, f"كلمات مفتاحية مشبوهة متعددة: {', '.join(hits[:5])}"
    if len(hits) == 2:
        return 1, f"كلمتان مفتاحيتان مشبوهتان: {', '.join(hits)}"
    return 0, ""


def _score_idn(hostname: str) -> Tuple[int, str]:
    if "xn--" in (hostname or "").lower() or NON_ASCII_RE.search(hostname or ""):
        return 2, "النطاق يحتوي punycode/أحرف غير ASCII (احتمال هجوم homograph)"
    return 0, ""


def _score_digits_hyphens(hostname: str) -> Tuple[int, str]:
    if not hostname:
        return 0, ""
    digits = sum(ch.isdigit() for ch in hostname)
    hyphens = hostname.count("-")
    score = 0
    msgs: List[str] = []
    if digits / max(len(hostname), 1) > 0.3:
        score += 1
        msgs.append("نسبة أرقام عالية في اسم المضيف")
    if hyphens >= 4:
        score += 1
        msgs.append(f"عدد كبير من الشرطات في اسم المضيف ({hyphens})")
    return (score, " | ".join(msgs)) if msgs else (0, "")


def _score_extensions(url: str) -> Tuple[int, str]:
    """فحص الامتدادات الخطرة في كامل الرابط (وليس المسار فقط)
    لأن المهاجم قد يخفيها في الـ query مثل: ?file=invoice.exe"""
    full = url.lower().split("#", 1)[0]  # تجاهل الـ fragment
    for ext in DANGEROUS_EXT:
        if (full.endswith(ext)
                or f"{ext}?" in full
                or f"{ext}&" in full
                or f"{ext}=" in full):
            return 2, f"ملف بامتداد خطِر محتمل: {ext}"
    return 0, ""


def _score_long_label(hostname: str) -> Tuple[int, str]:
    if not hostname:
        return 0, ""
    longest = max((len(p) for p in hostname.split(".")), default=0)
    if longest >= 40:
        return 1, f"عنصر نطاق طويل جداً ({longest} حرفاً)"
    return 0, ""


CHECKS = [
    lambda u, p: _score_length(u),
    lambda u, p: _score_ip(p.hostname or ""),
    lambda u, p: _score_at_sign(u, p),
    lambda u, p: _score_subdomains(p.hostname or ""),
    lambda u, p: _score_scheme(p),
    lambda u, p: _score_port(p),
    lambda u, p: _score_double_slash(p.path),
    lambda u, p: _score_tld(p.hostname or ""),
    lambda u, p: _score_shortener(p.hostname or ""),
    lambda u, p: _score_keywords(u),
    lambda u, p: _score_idn(p.hostname or ""),
    lambda u, p: _score_digits_hyphens(p.hostname or ""),
    lambda u, p: _score_extensions(u),
    lambda u, p: _score_long_label(p.hostname or ""),
]


# ---------------------- المنطق الرئيسي ----------------------
def analyze_url(url: str) -> dict:
    parsed = parse(url)
    total = 0
    reasons: List[str] = []

    for check in CHECKS:
        score, msg = check(url, parsed)
        if score:
            total += score
            if msg:
                reasons.append(f"({score:+d}) {msg}")

    if total >= 6:
        verdict = "خطير (يُرجّح تصيّد)"
        color = Colors.RED
    elif total >= 3:
        verdict = "مشبوه (يستدعي التحقق)"
        color = Colors.YELLOW
    else:
        verdict = "منخفض الخطورة"
        color = Colors.GREEN

    return {
        "url": url,
        "score": total,
        "verdict": verdict,
        "color": color,
        "reasons": reasons,
        "hostname": parsed.hostname or "",
        "scheme": parsed.scheme or "",
    }


def print_report(result: dict) -> None:
    print(Colors.c(Colors.CYAN, f"[*] الرابط: {result['url']}"))
    print(f"    المضيف: {result['hostname']} | المخطط: {result['scheme']}")
    print(f"    النتيجة: {result['score']} | "
          f"التقييم: {Colors.c(result['color'], result['verdict'])}")
    if result["reasons"]:
        print("    المؤشرات:")
        for reason in result["reasons"]:
            print(f"      - {reason}")
    else:
        print("    لا مؤشرات مشبوهة.")
    print("    ملاحظة: التقييم إرشادي؛ الروابط الشرعية الطويلة قد تُصنَّف 'مشبوهة'.")
    print()


def read_urls_from_file(path: Path) -> List[str]:
    if not path.is_file():
        print(f"[!] الملف غير موجود: {path}")
        sys.exit(1)
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="phishing_url_checker.py",
        description="كاشف روابط تصيد إرشادي (يعمل محلياً دون اتصال).",
    )
    parser.add_argument("urls", nargs="*",
                        help="رابط أو أكثر للتحليل")
    parser.add_argument("-f", "--file", type=Path,
                        help="ملف نصي يحتوي رابطاً في كل سطر")
    parser.add_argument("--no-color", action="store_true",
                        help="تعطيل ألوان الطرفية")
    args = parser.parse_args()

    if args.no_color:
        Colors.ENABLED = False

    urls: List[str] = list(args.urls or [])
    if args.file:
        urls.extend(read_urls_from_file(args.file))

    if not urls:
        parser.error("أدخل رابطاً واحداً على الأقل أو استخدم -f.")

    for url in urls:
        print_report(analyze_url(url))


if __name__ == "__main__":
    main()