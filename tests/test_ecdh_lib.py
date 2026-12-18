"""
Kiểm thử giao thức ECDH chuẩn SECP256R1 bằng thư viện `cryptography` (Phiên bản B).
Tác giả: Phạm Huy Hoàng - 3120224062 (Thành viên 2 – Kiểm định và báo cáo).
"""

import os
import secrets

import pytest
from cryptography.exceptions import InvalidTag

from src.ecdh_lib import LibraryECDHParty, decrypt_aes_gcm, derive_aes_key, encrypt_aes_gcm


def test_tc12_library_ecdh_p256_success() -> None:
    """
    TC-12: ECDH bằng thư viện `cryptography` trên SECP256R1 thực hiện thành công.
    Mong đợi: Shared secret 32 bytes trùng khớp, mã hóa/giải mã AES-GCM thành công.
    """
    alice = LibraryECDHParty.create("Alice")
    bob = LibraryECDHParty.create("Bob")

    shared_a = alice.compute_shared_secret(bob.export_public_bytes())
    shared_b = bob.compute_shared_secret(alice.export_public_bytes())

    assert len(shared_a) == 32
    assert shared_a == shared_b

    salt = secrets.token_bytes(16)
    key_a = derive_aes_key(shared_a, salt=salt)
    key_b = derive_aes_key(shared_b, salt=salt)
    assert key_a == key_b

    msg = b"ECDH P-256 test message"
    nonce, ct = encrypt_aes_gcm(key_a, msg)
    assert decrypt_aes_gcm(key_b, nonce, ct) == msg

    bad_ct = bytearray(ct)
    bad_ct[-1] ^= 0x80
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(key_b, nonce, bytes(bad_ct))


def test_tc16_wrong_aes_key_rejected() -> None:
    """
    TC-16: Trường hợp lỗi – Giải mã AES-GCM bằng sai khóa AES.
    Đầu vào: Bản mã được mã hóa bằng key_a, thử giải mã bằng wrong_key (32 bytes khác).
    Mong đợi: Ném cryptography.exceptions.InvalidTag.
    """
    key_a = secrets.token_bytes(32)
    wrong_key = secrets.token_bytes(32)
    while wrong_key == key_a:
        wrong_key = secrets.token_bytes(32)

    nonce, ct = encrypt_aes_gcm(key_a, b"Secret payload")
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(wrong_key, nonce, ct)


def test_tc17_empty_and_large_payload_aes_gcm() -> None:
    """
    TC-17: Trường hợp biên – Đầu vào rỗng (0 byte) và đầu vào lớn (1 MB) cho AES-GCM.
    Mong đợi: Mã hóa và giải mã chính xác cả 2 biên; nonce mỗi lần khác nhau;
              sửa 1 byte giữa dữ liệu 1 MB phải bị từ chối.
    """
    key = secrets.token_bytes(32)

    nonce_empty, ct_empty = encrypt_aes_gcm(key, b"")
    assert decrypt_aes_gcm(key, nonce_empty, ct_empty) == b""

    large_data = os.urandom(1024 * 1024)
    nonce_large, ct_large = encrypt_aes_gcm(key, large_data)
    assert nonce_large != nonce_empty
    assert decrypt_aes_gcm(key, nonce_large, ct_large) == large_data

    tampered_large = bytearray(ct_large)
    tampered_large[len(tampered_large) // 2] ^= 0x01
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(key, nonce_large, bytes(tampered_large))


def test_tc21_library_ecdh_invalid_public_keys_and_lengths() -> None:
    """
    TC-21: Kiểm tra ECDH thư viện từ chối khóa công khai P-256 rỗng, hỏng hoặc không thuộc đường cong,
    cùng khóa AES / nonce sai độ dài.
    """
    alice = LibraryECDHParty.create("Alice")

    # Khóa công khai rỗng, sai định dạng, hoặc điểm (x=1, y=1) không nằm trên P-256
    with pytest.raises(ValueError):
        alice.compute_shared_secret(b"")
    with pytest.raises(ValueError):
        alice.compute_shared_secret(b"\x04\x01\x02\x03")
    invalid_point_65b = b"\x04" + (1).to_bytes(32, "big") + (1).to_bytes(32, "big")
    with pytest.raises(ValueError):
        alice.compute_shared_secret(invalid_point_65b)

    with pytest.raises(ValueError):
        derive_aes_key(b"")
    with pytest.raises(ValueError):
        encrypt_aes_gcm(b"A" * 16, b"msg")
    valid_key = secrets.token_bytes(32)
    _, ct = encrypt_aes_gcm(valid_key, b"msg")
    with pytest.raises(ValueError):
        decrypt_aes_gcm(valid_key, b"1234", ct)
