**اللغات:** [English](README.md) | [العربية](README.ar.md)

# صندوق أدوات الأمان بلغة بايثون

مجموعة صغيرة من الأدوات المكتوبة بلغة بايثون للمهام الأمنية اليومية:
تشفير الملفات، تقييم قوة كلمات المرور، توليد كلمات مرور آمنة، فحص منافذ TCP،
وكشف روابط التصيد إرشادياً.

> مشروع تعليمي لبناء معرض الأعمال. استخدمه بمسؤولية.

## الأدوات

| الأداة | الملف | الغرض |
|---|---|---|
| تشفير الملفات | `file_crypto.py` | تشفير/فك تشفير الملفات باستخدام Fernet (AES-128-CBC + HMAC-SHA256) |
| فاحص قوة كلمات المرور | `password_strength_checker.py` | تقييم كلمة المرور، إعطاء نصائح للتحسين، وعرض مثال على التخزين الآمن بـ PBKDF2 والتحقق منه |
| مولّد كلمات المرور الآمنة | `secure_password_generator.py` | توليد كلمات مرور عشوائية باستخدام `secrets` (CSPRNG) |
| فاحص المنافذ | `port_scanner.py` | فحص منافذ TCP باستخدام `socket` و`ThreadPoolExecutor` |
| كاشف روابط التصيد | `phishing_url_checker.py` | فحص إرشادي دون اتصال لأنماط الروابط المشبوهة |

## تجربة سريعة (Quick Start)

```bash
git clone https://github.com/Hazm-Almoallem/python-security-toolkit.git
cd python-security-toolkit
pip install -r requirements.txt

# جرّب الأدوات:
python secure_password_generator.py -l 20 -c 3
python password_strength_checker.py --show-hash
python phishing_url_checker.py "http://paypal-login-verify.xyz/account"
python port_scanner.py 127.0.0.1
## المتطلبات

- Python 3.9 أو أحدث
- مكتبة `cryptography` (فقط لملف `file_crypto.py`)

```bash
pip install -r requirements.txt
