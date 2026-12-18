"""
Module cài đặt giao thức ECDH phiên bản tự viết (Phiên bản A - Minh họa học thuật).
Tác giả: [Dương Quang Sơn - 3120224123] (Thành viên 3 - ECDH tự cài đặt).

Bao gồm:
1. Sinh khóa bằng nguồn ngẫu nhiên an toàn `secrets`.
2. Trao đổi khóa công khai trên đường cong Elliptic tự cài đặt (kiểm tra chặt điểm sinh và khóa đối phương).
3. Dẫn xuất khóa đối xứng AES-256 bằng HKDF-SHA256 (RFC 5869) từ tọa độ x của shared secret
   được mã hóa độ dài byte cố định theo kích thước trường p (chuẩn SEC 1 / NIST SP 800-56A).
4. Mã hóa / giải mã xác thực bằng AES-GCM (AEAD) với nonce 96-bit mới cho mỗi lần mã hóa.

CẢNH BÁO BẢO MẬT:
    Phiên bản này chạy trên đường cong trường hữu hạn nhỏ để minh họa nguyên lý toán học,
    TUYỆT ĐỐI KHÔNG sử dụng cho bảo mật thực tế (hãy dùng `ecdh_lib.py` với P-256).
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config.settings import (
    AES_GCM_NONCE_BYTES,
    AES_KEY_SIZE_BYTES,
    DEMO_CURVE_PARAMS,
    LOGS_DIR,
    configure_utf8_console,
    ensure_directories,
)
from src.ecc_field import EllipticCurve, Point, find_sample_generator, is_strict_int


@dataclass
class ManualEncryptedPacket:
    """Gói tin truyền trên kênh công khai gồm salt HKDF, nonce 96-bit và bản mã AES-GCM."""

    hkdf_salt: bytes
    nonce: bytes
    ciphertext: bytes


@dataclass
class ManualECDHParty:
    """Đại diện cho một bên tham gia ECDH trên đường cong tự cài đặt."""

    name: str
    curve: EllipticCurve
    generator: Point
    order: int
    _private_key: int
    public_key: Point

    @classmethod
    def create(cls, name: str, curve: EllipticCurve, generator: Point, order: int) -> "ManualECDHParty":
        """
        Kiểm tra tham số miền (curve, generator, order) và sinh cặp khóa (d, Q = d*G)
        bằng `secrets.randbelow` (CSPRNG).
        """
        if not isinstance(curve, EllipticCurve):
            raise TypeError("Tham số curve phải là đối tượng EllipticCurve.")
        if not isinstance(generator, Point) or generator.is_infinity or not curve.is_on_curve(generator):
            raise ValueError("Điểm sinh G phải là một điểm hữu hạn nằm trên đường cong.")
        if not is_strict_int(order) or order <= 2:
            raise ValueError("Cấp của điểm sinh (order) phải là số nguyên lớn hơn 2.")
        if not curve.scalar_mul(order, generator).is_infinity:
            raise ValueError(f"Giá trị order = {order} không hợp lệ vì {order}*G != O.")

        # Sinh khóa riêng d ngẫu nhiên phân phối đều trong [1, order - 1]
        private_key = secrets.randbelow(order - 1) + 1
        public_key = curve.scalar_mul(private_key, generator)
        if public_key.is_infinity:
            raise ValueError("Khóa công khai sinh ra rơi vào điểm vô cực (order không phải cấp nguyên tố của G).")

        return cls(
            name=name,
            curve=curve,
            generator=generator,
            order=order,
            _private_key=private_key,
            public_key=public_key,
        )

    def compute_shared_secret(self, peer_public_key: Point) -> Point:
        """
        Tính điểm bí mật chung S = d * Q_peer.
        Kiểm tra điểm đối phương là Point hợp lệ, thuộc đường cong và khác điểm vô cực O.
        """
        if not isinstance(peer_public_key, Point):
            raise TypeError("Khóa công khai đối phương phải là kiểu Point.")
        if peer_public_key.is_infinity:
            raise ValueError("Khóa công khai nhận được là điểm vô cực (không hợp lệ).")
        if not self.curve.is_on_curve(peer_public_key):
            raise ValueError("Khóa công khai nhận được không nằm trên đường cong.")
        shared_point = self.curve.scalar_mul(self._private_key, peer_public_key)
        if shared_point.is_infinity:
            raise ValueError("Shared secret rơi vào điểm vô cực (không hợp lệ).")
        return shared_point


def derive_aes_key_from_point(
    shared_point: Point,
    salt: Optional[bytes] = None,
    info: bytes = b"DeTai10-Manual-ECDH-AES256-GCM",
    field_prime: Optional[int] = None,
) -> bytes:
    """
    Dẫn xuất khóa đối xứng 256-bit từ tọa độ x của shared point bằng HKDF-SHA256.
    Độ dài chuỗi byte IKM cố định theo kích thước trường p (chuẩn SEC 1 Section 2.3.5).
    """
    if not isinstance(shared_point, Point) or shared_point.is_infinity or shared_point.x is None:
        raise ValueError("Không thể dẫn xuất khóa từ điểm vô cực.")
    if shared_point.x < 0:
        raise ValueError("Tọa độ x của điểm chung phải là số nguyên không âm.")

    if field_prime is not None:
        if not is_strict_int(field_prime) or field_prime <= shared_point.x:
            raise ValueError("Tham số field_prime phải lớn hơn tọa độ x của điểm chung.")
        byte_len = max(1, (field_prime.bit_length() + 7) // 8)
    else:
        byte_len = max(4, (shared_point.x.bit_length() + 7) // 8)

    ikm = shared_point.x.to_bytes(byte_len, byteorder="big")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE_BYTES,
        salt=salt,
        info=info,
    )
    return hkdf.derive(ikm)


def encrypt_aes_gcm(key: bytes, plaintext: bytes, associated_data: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """
    Mã hóa dữ liệu bằng AES-256-GCM.
    Luôn sinh nonce 96-bit mới bằng `secrets.token_bytes` để tránh tái sử dụng nonce.
    Trả về (nonce, ciphertext_with_tag).
    """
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
    """
    Giải mã và xác thực tính toàn vẹn bằng AES-256-GCM.
    Ném `InvalidTag` nếu dữ liệu hoặc AAD bị chỉnh sửa.
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != AES_KEY_SIZE_BYTES:
        raise ValueError(f"Khóa AES phải là chuỗi byte có độ dài đúng {AES_KEY_SIZE_BYTES} bytes.")
    if not isinstance(nonce, (bytes, bytearray)) or len(nonce) != AES_GCM_NONCE_BYTES:
        raise ValueError(f"Nonce AES-GCM phải có độ dài đúng {AES_GCM_NONCE_BYTES} bytes (96-bit).")
    if not isinstance(ciphertext, (bytes, bytearray)):
        raise TypeError("Bản mã (ciphertext) phải ở dạng bytes.")
    aesgcm = AESGCM(bytes(key))
    return aesgcm.decrypt(bytes(nonce), bytes(ciphertext), associated_data)


def run_demo(
    save_evidence: bool = True,
    p: Optional[int] = None,
    a: Optional[int] = None,
    b: Optional[int] = None,
    message: str = "Xin chào Bob! Đây là thông điệp thử nghiệm ECDH tự cài đặt.",
) -> None:
    """Chạy minh họa giao thức ECDH tự cài đặt (Phiên bản A)."""
    configure_utf8_console()
    ensure_directories()

    use_default = p is None and a is None and b is None
    curve = EllipticCurve(
        p=DEMO_CURVE_PARAMS["p"] if p is None else p,
        a=DEMO_CURVE_PARAMS["a"] if a is None else a,
        b=DEMO_CURVE_PARAMS["b"] if b is None else b,
    )
    g = Point(*DEMO_CURVE_PARAMS["generator"]) if use_default else find_sample_generator(curve)
    order = curve.point_order(g)
    if order <= 2:
        raise ValueError(f"Điểm sinh {g} trên đường cong {curve} có cấp quá nhỏ ({order} <= 2) để minh họa ECDH.")

    alice = ManualECDHParty.create("Alice", curve, g, order)
    bob = ManualECDHParty.create("Bob", curve, g, order)

    # Hai bên trao đổi khóa công khai và tính shared secret
    secret_alice = alice.compute_shared_secret(bob.public_key)
    secret_bob = bob.compute_shared_secret(alice.public_key)
    same_secret = secret_alice == secret_bob

    # Alice tạo salt ngẫu nhiên 16 bytes, dẫn xuất khóa AES-256 và đóng gói salt + nonce + ciphertext gửi cho Bob
    hkdf_salt = secrets.token_bytes(16)
    aes_key_alice = derive_aes_key_from_point(secret_alice, salt=hkdf_salt, field_prime=curve.p)
    aad = b"Alice->Bob|ManualECDH"
    nonce, ciphertext = encrypt_aes_gcm(aes_key_alice, message.encode("utf-8"), aad)
    packet = ManualEncryptedPacket(hkdf_salt=hkdf_salt, nonce=nonce, ciphertext=ciphertext)

    # Bob nhận gói tin, lấy hkdf_salt công khai trong gói tin để dẫn xuất khóa và giải mã
    aes_key_bob = derive_aes_key_from_point(secret_bob, salt=packet.hkdf_salt, field_prime=curve.p)
    decrypted = decrypt_aes_gcm(aes_key_bob, packet.nonce, packet.ciphertext, aad).decode("utf-8")

    # Kiểm tra tính toàn vẹn: giả lập sửa 1 byte của ciphertext trên đường truyền
    tampered_ct = bytearray(packet.ciphertext)
    tampered_ct[0] ^= 0xFF
    tamper_rejected = False
    try:
        decrypt_aes_gcm(aes_key_bob, packet.nonce, bytes(tampered_ct), aad)
    except InvalidTag:
        tamper_rejected = True

    lines = [
        "=" * 65,
        "MINH HỌA CÔNG VIỆC 2A: ECDH TỰ CÀI ĐẶT (TRƯỜNG HỮU HẠN NHỎ)",
        "=" * 65,
        f"Đường cong: {curve}, điểm sinh G = {g}, cấp n = {order}",
        "Lưu ý: Khóa riêng được sinh bằng `secrets` và KHÔNG in ra màn hình.",
        f"Khóa công khai Alice Q_A = {alice.public_key}",
        f"Khóa công khai Bob   Q_B = {bob.public_key}",
        f"Shared secret Alice tính được S_A = {secret_alice}",
        f"Shared secret Bob   tính được S_B = {secret_bob}",
        f"Kiểm tra S_A == S_B: {'KHỚP' if same_secret else 'KHÔNG KHỚP'}",
        f"Salt HKDF truyền kèm gói tin (16B): {packet.hkdf_salt.hex()}",
        f"Khóa AES-256 dẫn xuất bằng HKDF khớp nhau: {'CÓ' if aes_key_alice == aes_key_bob else 'KHÔNG'}",
        f"Mã hóa AES-GCM (nonce 12B hex)   : {packet.nonce.hex()}",
        f"Bản rõ gốc     : {message}",
        f"Bản giải mã    : {decrypted}",
        f"Thử sửa 1 byte ciphertext => AES-GCM từ chối (InvalidTag): {'ĐÃ TỪ CHỐI' if tamper_rejected else 'LỖI'}",
        "Cảnh báo: Đường cong nhỏ chỉ minh họa toán học, KHÔNG dùng cho thực tế.",
    ]

    report = "\n".join(lines)
    print(report)

    if save_evidence:
        out_file = LOGS_DIR / "ecdh_manual_demo.txt"
        out_file.write_text(report, encoding="utf-8")
        print(f"\n[Minh chứng] Đã lưu kết quả ECDH tự cài đặt tại: {out_file}")


if __name__ == "__main__":
    run_demo()
