[![CI](https://github.com/Hazm-Almoallem/python-security-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/Hazm-Almoallem/python-security-toolkit/actions/workflows/ci.yml)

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
```

## المتطلبات

- Python 3.9 أو أحدث
- مكتبة `cryptography` (فقط لملف `file_crypto.py`)

```bash
pip install -r requirements.txt
```

## طريقة الاستخدام

### 1. تشفير الملفات
```bash
python file_crypto.py generate
python file_crypto.py encrypt notes.txt          # -> notes.txt.enc
python file_crypto.py decrypt notes.txt.enc      # -> notes.txt
```

### 2. فاحص قوة كلمات المرور
```bash
python password_strength_checker.py
python password_strength_checker.py --show-hash
```

خيار `--show-hash` يعرض الآن أيضاً **التحقق** باستخدام `hmac.compare_digest`
(مقارنة آمنة ضد هجمات التوقيت)، لترى دورة التخزين ← التحقق كاملة، وليس الهاش فقط.

### 3. مولّد كلمات المرور الآمنة
```bash
python secure_password_generator.py
python secure_password_generator.py -l 20 -c 5 --exclude-ambiguous
```

### 4. فاحص المنافذ
```bash
python port_scanner.py 127.0.0.1
python port_scanner.py scanme.nmap.org -p 22,80,443
python port_scanner.py 192.168.1.1 -p 1-1024 -w 200 -t 0.5
```

### 5. كاشف روابط التصيد
```bash
python phishing_url_checker.py "http://paypal-login-verify.xyz/account"
python phishing_url_checker.py "https://www.google.com"
python phishing_url_checker.py -f urls.txt --no-color
```

## ملاحظات أمنية

- **لا ترفع `secret.key` أو ملفات `*.enc` إلى GitHub أبداً.** وهي مضاف إليها بالفعل في ملف `.gitignore`.
- استخدام `hashlib.sha256` وحده **غير مناسب** لتخزين كلمات المرور. استخدم دالة
  بطيئة مع Salt عشوائي مثل PBKDF2 أو bcrypt أو Argon2. الأداة تعرض مثالاً على
  PBKDF2-HMAC-SHA256 **والتحقق منه** عبر `hmac.compare_digest` لمقاومة هجمات التوقيت.
- نستخدم `secrets` بدلاً من `random` في توليد كلمات المرور لأن `random` قابل للتنبؤ.
- `file_crypto.py` يستخدم Fernet الذي **لا يدعم التشفير التدفقي**؛ الملف كامل
  يُحمَّل في الذاكرة. للملفات الكبيرة جداً (>100 ميجابايت) استخدم حلاً قائماً على
  AES-GCM مع chunks.
- `port_scanner.py` يدعم حالياً **IPv4 فقط** (`AF_INET`). كل منفذ يُفحص بـ socket
  جديد (TCP connect يتطلب ذلك)، ففحص كامل 65535 منفذاً يعني آلاف الاتصالات —
  اضبط `-w` و`-t` بحكمة.
- **إخلاء مسؤولية قانوني:** أداة `port_scanner.py` للاستخدام التعليمي فقط. افحص
  فقط الأنظمة التي تملكها أو لديك إذن صريح بفحصها (مثل `127.0.0.1` أو مختبرات
  TryHackMe وHackTheBox).
- **إخلاء مسؤولية إرشادي:** أداة `phishing_url_checker.py` مساعد محلي إرشادي.
  تقييم "منخفض الخطورة" **لا يضمن** السلامة؛ تحقق دائماً عبر خدمة سمعة موثوقة قبل
  فتح أي رابط مجهول. قد تُصنَّف الروابط الشرعية الطويلة "مشبوهة" بحكم التصميم —
  تعامل مع النتيجة كمؤشر لا كحكم نهائي.

## المهارات الموضحة في المشروع

Python · تصميم أدوات سطر الأوامر (`argparse`) · التشفير (`Fernet` وPBKDF2) ·
المقارنة الآمنة ضد هجمات التوقيت (`hmac.compare_digest`) · التعبيرات النمطية
(Regex) · العشوائية الآمنة (`secrets`) · الشبكات (`socket`) · التوازي
(`ThreadPoolExecutor`) · تحليل الروابط (`urllib.parse`) · التقييم الإرشادي
(Heuristic) · معالجة الأخطاء · التعامل الرشيق مع `KeyboardInterrupt`

## الترخيص

MIT — راجع [LICENSE](LICENSE).
