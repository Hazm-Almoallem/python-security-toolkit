#!/usr/bin/env python3
"""
port_scanner.py — فاحص منافذ TCP تعليمي (socket + ThreadPoolExecutor).

تنبيه قانوني: استخدم هذه الأداة فقط على أنظمة تملكها أو لديك إذن صريح بفحصها
(مثل 127.0.0.1 أو مختبرات TryHackMe / HackTheBox). فحص أنظمة الآخرين دون إذن
قد يُعد جريمة في كثير من الدول.

ملاحظة تقنية: يدعم IPv4 فقط حالياً (AF_INET).
ملاحظة أداء: كل منفذ يُفحص بـ socket جديد (TCP connect يتطلب ذلك)؛
             لفحص كامل 65535 منفذاً توقّع آلاف الاتصالات — استخدم -w بحكمة.

أمثلة:
    python port_scanner.py 127.0.0.1
    python port_scanner.py scanme.nmap.org -p 22,80,443
    python port_scanner.py 192.168.1.1 -p 1-1024 -w 200 -t 0.5
"""

import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path
from typing import List

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 8080]


def parse_ports(spec: str) -> List[int]:
    """تحويل مواصفة المنافذ إلى قائمة أرقام.
    يقبل: 'common' أو '22,80,443' أو '1-1024' أو مزيج مثل '22,80,8000-8010'."""
    if spec.lower() == "common":
        return COMMON_PORTS[:]

    ports: List[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        try:
            if "-" in part:
                start_s, end_s = part.split("-", 1)
                start, end = int(start_s), int(end_s)
                if not (1 <= start <= end <= 65535):
                    raise ValueError
                ports.extend(range(start, end + 1))
            else:
                port = int(part)
                if not (1 <= port <= 65535):
                    raise ValueError
                ports.append(port)
        except ValueError:
            print(f"[!] مواصفة منافذ غير صالحة: '{part}'")
            sys.exit(1)

    # إزالة التكرار مع الحفاظ على الترتيب
    seen = set()
    unique: List[int] = []
    for p in ports:
        if p not in seen:
            seen.add(p)
            unique.append(p)
    return unique


def resolve_host(host: str) -> str:
    """تحويل اسم المضيف إلى عنوان IPv4، مع إيقاف واضح عند الفشل."""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        print(f"[!] تعذر حل اسم المضيف: {host}")
        sys.exit(1)


def service_name(port: int) -> str:
    """اسم الخدمة الشائع للمنفذ (ssh, http...) إن كان معروفاً."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def scan_port(ip: str, port: int, timeout: float) -> bool:
    """إرجاع True إذا كان المنفذ مفتوحاً (نجح الاتصال)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        return s.connect_ex((ip, port)) == 0


def scan_host(host: str, ports: List[int], timeout: float, workers: int) -> List[int]:
    ip = resolve_host(host)

    print(f"[*] الهدف: {host} ({ip})")
    print(f"[*] عدد المنافذ: {len(ports)} | المهلة: {timeout}s | الخيوط: {workers}")
    print(f"[*] بدأ الفحص: {datetime.now():%Y-%m-%d %H:%M:%S}\n")

    open_ports: List[int] = []
    executor = ThreadPoolExecutor(max_workers=workers)
    try:
        futures = {executor.submit(scan_port, ip, p, timeout): p for p in ports}
        for future in as_completed(futures):
            port = futures[future]
            try:
                if future.result():
                    open_ports.append(port)
                    print(f"[+] المنفذ {port} مفتوح ({service_name(port)})")
            except OSError:
                pass  # خطأ شبكة على منفذ واحد لا يوقف الفحص كله
    except KeyboardInterrupt:
        print("\n[!] تم الإيقاف بواسطة المستخدم. إلغاء المهام المعلّقة...")
        executor.shutdown(wait=False, cancel_futures=True)
        open_ports.sort()
        print(f"[*] نتائج جزئية ({len(open_ports)}): {open_ports}")
        sys.exit(130)  # 128 + SIGINT (خروج فوري دون انتظار الخيوط الجارية)
    else:
        executor.shutdown(wait=True)

    open_ports.sort()
    print(f"\n[*] انتهى الفحص: {datetime.now():%Y-%m-%d %H:%M:%S}")
    print(f"[*] المنافذ المفتوحة ({len(open_ports)}): {open_ports}")
    return open_ports


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="port_scanner.py",
        description="فاحص منافذ TCP تعليمي (للاستخدام على أنظمة تملكها أو لديك إذن بفحصها فقط).",
    )
    parser.add_argument("target", help="عنوان IP أو اسم مضيف (مثال: 127.0.0.1)")
    parser.add_argument("-p", "--ports", default="common",
                        help="المنافذ: 'common' أو '22,80,443' أو '1-1024' (افتراضي: common)")
    parser.add_argument("-t", "--timeout", type=float, default=1.0,
                        help="مهلة الاتصال بالثواني لكل منفذ (افتراضي: 1.0)")
    parser.add_argument("-w", "--workers", type=int, default=100,
                        help="عدد الخيوط المتوازية (افتراضي: 100)")
    parser.add_argument("-o", "--output", type=Path,
                        help="حفظ النتائج في ملف نصي")
    args = parser.parse_args()

    if args.workers < 1 or args.timeout <= 0:
        print("[!] قيم غير صالحة للمهلة أو عدد الخيوط.")
        sys.exit(1)

    ports = parse_ports(args.ports)
    open_ports = scan_host(args.target, ports, args.timeout, args.workers)

    if args.output:
        lines = [
            f"Target: {args.target}",
            f"Scanned ports: {len(ports)}",
            f"Open ports: {', '.join(map(str, open_ports)) or 'none'}",
        ]
        args.output.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"[+] تم حفظ النتائج في: {args.output}")


if __name__ == "__main__":
    main()