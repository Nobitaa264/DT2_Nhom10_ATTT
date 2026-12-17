"""
Kiểm thử giao thức ECDH tự cài đặt (Phiên bản A) và AES-GCM.
Tác giả: Phạm Huy Hoàng - 3120224062 (Thành viên 2 – Kiểm định và báo cáo).
"""

import secrets

import pytest
from cryptography.exceptions import InvalidTag

from src.ecc_field import INFINITY, EllipticCurve, Point
from src.ecdh import (
    ManualECDHParty,
    decrypt_aes_gcm,
    derive_aes_key_from_point,
    encrypt_aes_gcm,
)


def test_tc10_manual_ecdh_shared_secret_match() -> None:
    """
    TC-10: ECDH tự cài đặt – Alice và Bob có cùng shared secret.
    Đầu vào: Đường cong p=17, a=2, b=2, G=(5, 1).
    Mong đợi: S_A == S_B và khóa AES dẫn xuất giống hệt nhau.
    """
    curve = EllipticCurve(p=17, a=2, b=2)
    g = Point(5, 1)
    order = curve.point_order(g)

    alice = ManualECDHParty.create("Alice", curve, g, order)
    bob = ManualECDHParty.create("Bob", curve, g, order)

    s_alice = alice.compute_shared_secret(bob.public_key)
    s_bob = bob.compute_shared_secret(alice.public_key)

    assert s_alice == s_bob
    assert s_alice != INFINITY

    salt = secrets.token_bytes(16)
    k1 = derive_aes_key_from_point(s_alice, salt=salt, field_prime=curve.p)
    k2 = derive_aes_key_from_point(s_bob, salt=salt, field_prime=curve.p)
    assert k1 == k2


def test_tc11_aes_gcm_encrypt_decrypt_and_tamper_rejection() -> None:
    """
    TC-11: AES-GCM mã hóa/giải mã thành công và từ chối dữ liệu bị chỉnh sửa.
    Đầu vào: Bản rõ UTF-8, AAD, khóa AES-256 dẫn xuất từ ECDH.
    Mong đợi: Giải mã đúng bản gốc; sửa 1 bit ciphertext hoặc sai AAD phải ném InvalidTag.
    """
    curve = EllipticCurve(p=17, a=2, b=2)
    g = Point(5, 1)
    order = curve.point_order(g)

    alice = ManualECDHParty.create("Alice", curve, g, order)
    bob = ManualECDHParty.create("Bob", curve, g, order)

    salt = secrets.token_bytes(16)
    key_a = derive_aes_key_from_point(alice.compute_shared_secret(bob.public_key), salt=salt, field_prime=curve.p)
    key_b = derive_aes_key_from_point(bob.compute_shared_secret(alice.public_key), salt=salt, field_prime=curve.p)

    plaintext = b"Du lieu mat can bao ve toan ven."
    aad = b"session-aad"
    nonce, ciphertext = encrypt_aes_gcm(key_a, plaintext, aad)

    assert decrypt_aes_gcm(key_b, nonce, ciphertext, aad) == plaintext

    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(key_b, nonce, bytes(tampered), aad)

    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(key_b, nonce, ciphertext, b"wrong-aad")


def test_tc20_manual_ecdh_invalid_domain_and_key_nonce_lengths() -> None:
    """
    TC-20: Kiểm tra ECDH tự cài đặt từ chối điểm sinh sai, khóa đối phương là O / ngoài đường cong,
    và từ chối khóa AES / nonce sai kích thước.
    """
    curve = EllipticCurve(p=17, a=2, b=2)
    g = Point(5, 1)
    order = curve.point_order(g)

    # Điểm sinh là điểm vô cực hoặc không thuộc đường cong, hoặc sai order
    with pytest.raises(ValueError):
        ManualECDHParty.create("Alice", curve, INFINITY, order)
    with pytest.raises(ValueError):
        ManualECDHParty.create("Alice", curve, Point(5, 2), order)
    with pytest.raises(ValueError):
        ManualECDHParty.create("Alice", curve, g, order - 1)

    alice = ManualECDHParty.create("Alice", curve, g, order)
    with pytest.raises(ValueError):
        alice.compute_shared_secret(INFINITY)
    with pytest.raises(ValueError):
        alice.compute_shared_secret(Point(5, 2))
    with pytest.raises(ValueError):
        derive_aes_key_from_point(INFINITY)

    # Sai độ dài khóa AES (16 bytes thay vì 32 bytes) và sai độ dài nonce (8 bytes thay vì 12 bytes)
    with pytest.raises(ValueError):
        encrypt_aes_gcm(b"0" * 16, b"test")
    valid_key = secrets.token_bytes(32)
    _, ct = encrypt_aes_gcm(valid_key, b"test")
    with pytest.raises(ValueError):
        decrypt_aes_gcm(valid_key, b"short_iv", ct)
