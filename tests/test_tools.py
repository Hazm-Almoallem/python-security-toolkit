"""Unit tests for the Python Security Toolkit."""

import socket
import sys
from pathlib import Path

import pytest

# Allow importing modules from the project root
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import file_crypto  # noqa: E402
import password_strength_checker as psc  # noqa: E402
import phishing_url_checker as puc  # noqa: E402
import port_scanner  # noqa: E402
import secure_password_generator as spg  # noqa: E402


# ---------------------- password_strength_checker ----------------------

class TestPasswordStrength:
    def test_common_password_is_weak(self):
        strength, score, feedback = psc.check_password_strength("password")
        assert strength == "ضعيفة"
        assert score == 0
        assert any("شائعة" in tip for tip in feedback)

    def test_strong_password(self):
        strength, score, feedback = psc.check_password_strength("Tr0ub4dor&3!LongPass")
        assert score >= 6
        assert strength in ("قوية", "قوية جداً")

    def test_short_password_flagged(self):
        _, score, feedback = psc.check_password_strength("Ab1!")
        assert score < 6
        assert any("قصيرة" in tip for tip in feedback)

    def test_single_class_capped(self):
        _, score, _ = psc.check_password_strength("aaaaaaaaaaaaaaaaaaaa")
        assert score <= 2

    def test_pbkdf2_hash_and_verify_roundtrip(self):
        stored = psc.hash_password_pbkdf2("MyS3cret!Pass", iterations=1000)
        assert stored.startswith("pbkdf2_sha256$1000$")
        assert psc.verify_password_pbkdf2("MyS3cret!Pass", stored) is True
        assert psc.verify_password_pbkdf2("WrongPass", stored) is False

    def test_verify_rejects_malformed(self):
        assert psc.verify_password_pbkdf2("x", "not-a-valid-hash") is False
        assert psc.verify_password_pbkdf2("x", "sha256$1$aa$bb") is False


# ---------------------- secure_password_generator ----------------------

class TestPasswordGenerator:
    def test_length_and_classes(self):
        pools, alphabet = spg.build_pools(True, True, True, False)
        pwd = spg.generate_password(16, pools, alphabet)
        assert len(pwd) == 16
        assert any(c.islower() for c in pwd)
        assert any(c.isupper() for c in pwd)
        assert any(c.isdigit() for c in pwd)

    def test_exclude_ambiguous(self):
        pools, alphabet = spg.build_pools(True, True, True, True)
        for ch in spg.AMBIGUOUS:
            assert ch not in alphabet

    def test_length_too_short_raises(self):
        pools, alphabet = spg.build_pools(True, True, True, False)
        with pytest.raises(ValueError):
            spg.generate_password(2, pools, alphabet)

    def test_unique_passwords(self):
        pools, alphabet = spg.build_pools(True, True, True, False)
        pwds = {spg.generate_password(20, pools, alphabet) for _ in range(20)}
        assert len(pwds) == 20


# ---------------------- phishing_url_checker ----------------------

class TestPhishingURL:
    def test_obvious_phishing_is_dangerous(self):
        result = puc.analyze_url("http://paypal-login-verify.xyz/account")
        assert result["score"] >= 5
        assert "خطير" in result["verdict"] or "مشبوه" in result["verdict"]

    def test_google_is_low_risk(self):
        result = puc.analyze_url("https://www.google.com")
        assert result["score"] < 3
        assert "منخفض" in result["verdict"]

    def test_ip_host_flagged(self):
        result = puc.analyze_url("http://192.168.1.1/login")
        assert result["score"] >= 3

    def test_at_sign_in_netloc_flagged(self):
        result = puc.analyze_url("http://evil.com@real-site.com/path")
        assert any("@" in r for r in result["reasons"])

    def test_dangerous_scheme_flagged(self):
        result = puc.analyze_url("javascript:alert(1)")
        assert any("مخطط" in r for r in result["reasons"])

    def test_executable_in_query_flagged(self):
        result = puc.analyze_url("https://example.com/download?file=invoice.exe")
        assert any("امتداد" in r for r in result["reasons"])


# ---------------------- port_scanner ----------------------

class TestPortScanner:
    def test_parse_ports_common(self):
        assert port_scanner.parse_ports("common") == port_scanner.COMMON_PORTS

    def test_parse_ports_mixed(self):
        assert port_scanner.parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]

    def test_parse_ports_dedup(self):
        assert port_scanner.parse_ports("80,80,443") == [80, 443]

    def test_parse_ports_invalid_exits(self):
        with pytest.raises(SystemExit):
            port_scanner.parse_ports("99999")

    def test_scan_open_local_socket(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            assert port_scanner.scan_port("127.0.0.1", port, timeout=1.0) is True


# ---------------------- file_crypto ----------------------

class TestFileCrypto:
    def test_generate_and_load_key(self, tmp_path):
        key_file = tmp_path / "secret.key"
        file_crypto.generate_key(key_file)
        assert key_file.exists()
        key = file_crypto.load_key(key_file)
        assert len(key) == 44  # urlsafe base64 of 32 bytes

    def test_encrypt_decrypt_roundtrip(self, tmp_path):
        key_file = tmp_path / "secret.key"
        file_crypto.generate_key(key_file)
        key = file_crypto.load_key(key_file)

        src = tmp_path / "notes.txt"
        src.write_text("hello secret world", encoding="utf-8")

        enc = tmp_path / "notes.txt.enc"
        file_crypto.encrypt_file(src, key, output=enc)
        assert enc.exists()
        assert enc.read_bytes() != src.read_bytes()

        dec = tmp_path / "notes.dec.txt"
        file_crypto.decrypt_file(enc, key, output=dec)
        assert dec.read_text(encoding="utf-8") == "hello secret world"

    def test_decrypt_with_wrong_key_fails(self, tmp_path):
        k1 = tmp_path / "k1.key"
        k2 = tmp_path / "k2.key"
        file_crypto.generate_key(k1)
        file_crypto.generate_key(k2)

        src = tmp_path / "a.txt"
        src.write_text("data", encoding="utf-8")
        enc = tmp_path / "a.txt.enc"
        file_crypto.encrypt_file(src, file_crypto.load_key(k1), output=enc)

        with pytest.raises(SystemExit):
            file_crypto.decrypt_file(enc, file_crypto.load_key(k2),
                                     output=tmp_path / "out.txt")

    def test_load_invalid_key_exits(self, tmp_path):
        bad = tmp_path / "bad.key"
        bad.write_bytes(b"not-a-valid-fernet-key")
        with pytest.raises(SystemExit):
            file_crypto.load_key(bad)"""Unit tests for the Python Security Toolkit."""

import socket
import sys
from pathlib import Path

import pytest

# Allow importing modules from the project root
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import file_crypto  # noqa: E402
import password_strength_checker as psc  # noqa: E402
import phishing_url_checker as puc  # noqa: E402
import port_scanner  # noqa: E402
import secure_password_generator as spg  # noqa: E402


# ---------------------- password_strength_checker ----------------------

class TestPasswordStrength:
    def test_common_password_is_weak(self):
        strength, score, feedback = psc.check_password_strength("password")
        assert strength == "ضعيفة"
        assert score == 0
        assert any("شائعة" in tip for tip in feedback)

    def test_strong_password(self):
        strength, score, feedback = psc.check_password_strength("Tr0ub4dor&3!LongPass")
        assert score >= 6
        assert strength in ("قوية", "قوية جداً")

    def test_short_password_flagged(self):
        _, score, feedback = psc.check_password_strength("Ab1!")
        assert score < 6
        assert any("قصيرة" in tip for tip in feedback)

    def test_single_class_capped(self):
        _, score, _ = psc.check_password_strength("aaaaaaaaaaaaaaaaaaaa")
        assert score <= 2

    def test_pbkdf2_hash_and_verify_roundtrip(self):
        stored = psc.hash_password_pbkdf2("MyS3cret!Pass", iterations=1000)
        assert stored.startswith("pbkdf2_sha256$1000$")
        assert psc.verify_password_pbkdf2("MyS3cret!Pass", stored) is True
        assert psc.verify_password_pbkdf2("WrongPass", stored) is False

    def test_verify_rejects_malformed(self):
        assert psc.verify_password_pbkdf2("x", "not-a-valid-hash") is False
        assert psc.verify_password_pbkdf2("x", "sha256$1$aa$bb") is False


# ---------------------- secure_password_generator ----------------------

class TestPasswordGenerator:
    def test_length_and_classes(self):
        pools, alphabet = spg.build_pools(True, True, True, False)
        pwd = spg.generate_password(16, pools, alphabet)
        assert len(pwd) == 16
        assert any(c.islower() for c in pwd)
        assert any(c.isupper() for c in pwd)
        assert any(c.isdigit() for c in pwd)

    def test_exclude_ambiguous(self):
        pools, alphabet = spg.build_pools(True, True, True, True)
        for ch in spg.AMBIGUOUS:
            assert ch not in alphabet

    def test_length_too_short_raises(self):
        pools, alphabet = spg.build_pools(True, True, True, False)
        with pytest.raises(ValueError):
            spg.generate_password(2, pools, alphabet)

    def test_unique_passwords(self):
        pools, alphabet = spg.build_pools(True, True, True, False)
        pwds = {spg.generate_password(20, pools, alphabet) for _ in range(20)}
        assert len(pwds) == 20


# ---------------------- phishing_url_checker ----------------------

class TestPhishingURL:
    def test_obvious_phishing_is_dangerous(self):
        result = puc.analyze_url("http://paypal-login-verify.xyz/account")
        assert result["score"] >= 5
        assert "خطير" in result["verdict"] or "مشبوه" in result["verdict"]

    def test_google_is_low_risk(self):
        result = puc.analyze_url("https://www.google.com")
        assert result["score"] < 3
        assert "منخفض" in result["verdict"]

    def test_ip_host_flagged(self):
        result = puc.analyze_url("http://192.168.1.1/login")
        assert result["score"] >= 3

    def test_at_sign_in_netloc_flagged(self):
        result = puc.analyze_url("http://evil.com@real-site.com/path")
        assert any("@" in r for r in result["reasons"])

    def test_dangerous_scheme_flagged(self):
        result = puc.analyze_url("javascript:alert(1)")
        assert any("مخطط" in r for r in result["reasons"])

    def test_executable_in_query_flagged(self):
        result = puc.analyze_url("https://example.com/download?file=invoice.exe")
        assert any("امتداد" in r for r in result["reasons"])


# ---------------------- port_scanner ----------------------

class TestPortScanner:
    def test_parse_ports_common(self):
        assert port_scanner.parse_ports("common") == port_scanner.COMMON_PORTS

    def test_parse_ports_mixed(self):
        assert port_scanner.parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]

    def test_parse_ports_dedup(self):
        assert port_scanner.parse_ports("80,80,443") == [80, 443]

    def test_parse_ports_invalid_exits(self):
        with pytest.raises(SystemExit):
            port_scanner.parse_ports("99999")

    def test_scan_open_local_socket(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            assert port_scanner.scan_port("127.0.0.1", port, timeout=1.0) is True


# ---------------------- file_crypto ----------------------

class TestFileCrypto:
    def test_generate_and_load_key(self, tmp_path):
        key_file = tmp_path / "secret.key"
        file_crypto.generate_key(key_file)
        assert key_file.exists()
        key = file_crypto.load_key(key_file)
        assert len(key) == 44  # urlsafe base64 of 32 bytes

    def test_encrypt_decrypt_roundtrip(self, tmp_path):
        key_file = tmp_path / "secret.key"
        file_crypto.generate_key(key_file)
        key = file_crypto.load_key(key_file)

        src = tmp_path / "notes.txt"
        src.write_text("hello secret world", encoding="utf-8")

        enc = tmp_path / "notes.txt.enc"
        file_crypto.encrypt_file(src, key, output=enc)
        assert enc.exists()
        assert enc.read_bytes() != src.read_bytes()

        dec = tmp_path / "notes.dec.txt"
        file_crypto.decrypt_file(enc, key, output=dec)
        assert dec.read_text(encoding="utf-8") == "hello secret world"

    def test_decrypt_with_wrong_key_fails(self, tmp_path):
        k1 = tmp_path / "k1.key"
        k2 = tmp_path / "k2.key"
        file_crypto.generate_key(k1)
        file_crypto.generate_key(k2)

        src = tmp_path / "a.txt"
        src.write_text("data", encoding="utf-8")
        enc = tmp_path / "a.txt.enc"
        file_crypto.encrypt_file(src, file_crypto.load_key(k1), output=enc)

        with pytest.raises(SystemExit):
            file_crypto.decrypt_file(enc, file_crypto.load_key(k2),
                                     output=tmp_path / "out.txt")

    def test_load_invalid_key_exits(self, tmp_path):
        bad = tmp_path / "bad.key"
        bad.write_bytes(b"not-a-valid-fernet-key")
        with pytest.raises(SystemExit):
            file_crypto.load_key(bad)
