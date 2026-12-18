"""
Module cài đặt giao thức ECDH bằng thư viện chuẩn `cryptography` (Phiên bản B – Chuẩn thực tế).
Tác giả: [Lê Minh Quân_3120224116] (Thành viên 4 – ECDH bằng thư viện).

Sử dụng:
- Đường cong chuẩn NIST P-256 (SECP256R1), mức an toàn ước tính ~128 bit.
- Trao đổi khóa ECDH kèm kiểm tra điểm công khai hợp lệ định dạng X9.62.
- Dẫn xuất khóa đối xứng bằng HKDF-SHA256 (RFC 5869).
- Mã hóa/giải mã xác thực bằng AES-256-GCMt.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config.settings import (
    AES_GCM_NONCE_BYTES,
    AES_KEY_SIZE_BYTES,
    ECC_STANDARD_CURVE_NAME,
    LOGS_DIR,
    configure_utf8_console,
    ensure_directories,
)


@dataclass
class LibraryEncryptedPacket:
    """Gói tin truyền trên kênh công khai gồm salt HKDF, nonce 96-bit và bản mã AES-GCM."""

    hkdf_salt: bytes
    nonce: bytes
    ciphertext: bytes


@dataclass
class LibraryECDHParty:
    """Đại diện cho một bên tham gia ECDH sử dụng đường cong chuẩn SECP256R1."""

    name: str
    _private_key: ec.EllipticCurvePrivateKey
    public_key: ec.EllipticCurvePublicKey

    @classmethod
    def create(cls, name: str) -> "LibraryECDHParty":
        """Sinh cặp khóa ECDH trên đường cong SECP256R1."""
        priv = ec.generate_private_key(ec.SECP256R1())
        return cls(name=name, _private_key=priv, public_key=priv.public_key())

    def export_public_bytes(self) -> bytes:
        """Xuất khóa công khai dưới dạng X9.62 Uncompressed Point (65 bytes cho P-256)."""
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )

    def compute_shared_secret(self, peer_public_bytes: bytes) -> bytes:
        """
        Nạp khóa công khai của đối phương (kiểm tra điểm hợp lệ trên P-256)
        và thực hiện trao đổi khóa ECDH trả về 32 bytes shared secret.
        """
        if not isinstance(peer_public_bytes, (bytes, bytearray)) or len(peer_public_bytes) == 0:
            raise ValueError("Khóa công khai đối phương phải là chuỗi byte X9.62 không rỗng.")
        peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes(peer_public_bytes))
        return self._private_key.exchange(ec.ECDH(), peer_pub)


def derive_aes_key(
    shared_secret: bytes,
    salt: Optional[bytes] = None,
    info: bytes = b"DeTai10-Library-ECDH-P256-AES256-GCM",
) -> bytes:
    """Dẫn xuất khóa AES-256 (32 bytes) từ shared secret bằng HKDF-SHA256."""
    if not isinstance(shared_secret, (bytes, bytearray)) or len(shared_secret) == 0:
        raise ValueError("Shared secret đầu vào của HKDF không được rỗng.")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE_BYTES,
        salt=salt,
        info=info,
    )
    return hkdf.derive(bytes(shared_secret))


def encrypt_aes_gcm(key: bytes, plaintext: bytes, associated_data: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Mã hóa AES-256-GCM với nonce 96-bit ngẫu nhiên mới cho mỗi lần gọi."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != AES_KEY_SIZE_BYTES:
        raise ValueError(f"Khóa AES phải là chuỗi byte có độ dài đúng {AES_KEY_SIZE_BYTES} bytes.")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("Dữ liệu bản rõ (plaintext) phải ở dạng bytes.")
    nonce = secrets.token_bytes(AES_GCM_NONCE_BYTES)
    aesgcm = AESGCM(bytes(key))
    ciphertext = aesgcm.encrypt(nonce, bytes(plaintext), associated_data)
    return nonce, ciphertext


def decrypt_aes_gcm(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    associated_data: Optional[bytes] = None,
) -> bytes:
    """Giải mã và xác thực AES-256-GCM."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != AES_KEY_SIZE_BYTES:
        raise ValueError(f"Khóa AES phải là chuỗi byte có độ dài đúng {AES_KEY_SIZE_BYTES} bytes.")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != AES_GCM_NONCE_BYTES:
        raise ValueError(f"Nonce AES-GCM phải có độ dài đúng {AES_GCM_NONCE_BYTES} bytes (96-bit).")
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError("Bản mã (ciphertext) phải ở dạng bytes.")
    aesgcm = AESGCM(bytes(key))
    return aesgcm.decrypt(bytes(nonce), bytes(ciphertext), associated_data)


def compare_manual_vs_library() -> str:
    """Đối chiếu quy trình và đặc điểm giữa ECDH tự cài đặt (2A) và thư viện (2B)."""
    comparison = [
        "--- ĐỐI CHIẾU ECDH TỰ CÀI ĐẶT (2A) VÀ THƯ VIỆN `cryptography` (2B) ---",
        f"{'Tiêu chí':<28} | {'Phiên bản A (Tự cài đặt)':<30} | {'Phiên bản B (cryptography)':<32}",
        "-" * 96,
        f"{'Đường cong sử dụng':<28} | {'p=17, a=2, b=2 (minh họa)':<30} | {ECC_STANDARD_CURVE_NAME:<32}",
        f"{'Mức an toàn ước tính':<28} | {'Không an toàn (chỉ học thuật)':<30} | {'~128-bit (chuẩn công nghiệp)':<32}",
        f"{'Nguồn ngẫu nhiên':<28} | {'secrets.randbelow()':<30} | {'OS CSPRNG qua OpenSSL':<32}",
        f"{'Hàm dẫn xuất khóa (KDF)':<28} | {'HKDF-SHA256 (RFC 5869)':<30} | {'HKDF-SHA256 (RFC 5869)':<32}",
        f"{'Mã hóa xác thực (AEAD)':<28} | {'AES-256-GCM (nonce 96-bit)':<30} | {'AES-256-GCM (nonce 96-bit)':<32}",
        f"{'Phòng chống MITM mặc định':<28} | {'Không (chưa xác thực khóa)':<30} | {'Không (cần chữ ký/PKI)':<32}",
    ]
    return "\n".join(comparison)


def run_demo(
    save_evidence: bool = True,
    message: str = "Thông điệp bảo mật thực tế qua ECDH P-256 + HKDF + AES-GCM.",
) -> None:
    """Chạy minh họa ECDH chuẩn P-256 bằng thư viện `cryptography` (Phiên bản B)."""
    configure_utf8_console()
    ensure_directories()

    alice = LibraryECDHParty.create("Alice")
    bob = LibraryECDHParty.create("Bob")

    pub_a_bytes = alice.export_public_bytes()
    pub_b_bytes = bob.export_public_bytes()

    shared_a = alice.compute_shared_secret(pub_b_bytes)
    shared_b = bob.compute_shared_secret(pub_a_bytes)

    # Alice sinh salt HKDF ngẫu nhiên và đính kèm trong gói tin gửi Bob
    hkdf_salt = secrets.token_bytes(16)
    key_a = derive_aes_key(shared_a, salt=hkdf_salt)
    aad = b"Alice->Bob|SECP256R1"
    nonce, ciphertext = encrypt_aes_gcm(key_a, message.encode("utf-8"), aad)
    packet = LibraryEncryptedPacket(hkdf_salt=hkdf_salt, nonce=nonce, ciphertext=ciphertext)

    # Bob nhận gói tin, trích xuất hkdf_salt để dẫn xuất khóa tương ứng và giải mã
    key_b = derive_aes_key(shared_b, salt=packet.hkdf_salt)
    decrypted = decrypt_aes_gcm(key_b, packet.nonce, packet.ciphertext, aad).decode("utf-8")

    # Thử giả mạo dữ liệu để kiểm chứng xác thực AES-GCM
    tampered = bytearray(packet.ciphertext)
    tampered[-1] ^= 0x01
    tamper_rejected = False
    try:
        decrypt_aes_gcm(key_b, packet.nonce, bytes(tampered), aad)
    except InvalidTag:
        tamper_rejected = True

    lines = [
        "=" * 65,
        "MINH HỌA CÔNG VIỆC 2B: ECDH BẰNG THƯ VIỆN CRYPTOGRAPHY (P-256)",
        "=" * 65,
        f"Đường cong: {ECC_STANDARD_CURVE_NAME}",
        f"Khóa công khai Alice (X9.62, {len(pub_a_bytes)} bytes): {pub_a_bytes.hex()[:48]}...",
        f"Khóa công khai Bob   (X9.62, {len(pub_b_bytes)} bytes): {pub_b_bytes.hex()[:48]}...",
        f"Shared secret khớp nhau (32 bytes): {'KHỚP' if shared_a == shared_b else 'KHÔNG KHỚP'}",
        f"Salt HKDF truyền kèm gói tin (16B): {packet.hkdf_salt.hex()}",
        f"Khóa AES-256 dẫn xuất khớp nhau    : {'CÓ' if key_a == key_b else 'KHÔNG'}",
        f"Bản rõ gốc  : {message}",
        f"Bản giải mã : {decrypted}",
        f"Thử sửa ciphertext => AES-GCM từ chối: {'ĐÃ TỪ CHỐI' if tamper_rejected else 'LỖI'}",
        "",
        compare_manual_vs_library(),
    ]

    report = "\n".join(lines)
    print(report)

    if save_evidence:
        out_file = LOGS_DIR / "ecdh_library_demo.txt"
        out_file.write_text(report, encoding="utf-8")
        print(f"\n[Minh chứng] Đã lưu kết quả ECDH thư viện & đối chiếu tại: {out_file}")


if __name__ == "__main__":
    run_demo()
