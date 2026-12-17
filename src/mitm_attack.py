"""
Module mô phỏng tấn công Man-in-the-Middle (MITM) vào giao thức ECDH không xác thực.
Tác giả: Nguyễn Đình Minh Đạt - 3120224028 (Thành viên 6 – Bảo mật giao thức, MITM và Phòng chống).

PHẠM VI:
    Mô phỏng hoàn toàn cục bộ trong bộ nhớ (Alice, Bob, Mallory),
    không thực hiện bất kỳ tấn công mạng thật nào.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config.settings import (
    AES_GCM_NONCE_BYTES,
    AES_KEY_SIZE_BYTES,
    LOGS_DIR,
    configure_utf8_console,
    ensure_directories,
)
from src.threat_model import format_threat_model_report


@dataclass
class WireCipherPacket:
    """Gói tin mã hóa truyền trên kênh công khai (bao gồm hkdf_salt, nonce và ciphertext)."""

    hkdf_salt: bytes
    nonce: bytes
    ciphertext: bytes


@dataclass
class MITMAttackResult:
    """Kết quả chi tiết của kịch bản tấn công MITM vào ECDH không xác thực."""

    alice_original_pub: bytes
    bob_original_pub: bytes
    mallory_fake_pub_for_bob: bytes
    mallory_fake_pub_for_alice: bytes
    alice_shared_secret: bytes
    bob_shared_secret: bytes
    mallory_secret_with_alice: bytes
    mallory_secret_with_bob: bytes
    alice_bob_secrets_match: bool
    mallory_matches_both: bool
    original_message: str
    mallory_intercepted_plaintext: str
    mallory_modified_plaintext: str
    bob_received_plaintext: str
    log_text: str


class _ECDHNode:
    """Đối tượng mô phỏng một thực thể tạo cặp khóa ECDH P-256 trong bộ nhớ."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._priv = ec.generate_private_key(ec.SECP256R1())
        self.pub_bytes = self._priv.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )

    def derive_shared(self, peer_pub_bytes: bytes) -> bytes:
        peer_pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), peer_pub_bytes)
        return self._priv.exchange(ec.ECDH(), peer_pub)


def _derive_aes_key(shared_secret: bytes, salt: bytes) -> bytes:
    """Dẫn xuất khóa AES-256 từ shared secret và salt công khai bằng HKDF-SHA256."""
    return HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE_BYTES,
        salt=salt,
        info=b"DeTai10-Unauthenticated-ECDH",
    ).derive(shared_secret)


def _build_encrypted_packet(shared_secret: bytes, plaintext: str) -> WireCipherPacket:
    """Sinh salt 16B và nonce 12B mới, dẫn xuất khóa AES-256 và đóng gói bản mã gửi lên kênh."""
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(AES_GCM_NONCE_BYTES)
    key = _derive_aes_key(shared_secret, salt)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), None)
    return WireCipherPacket(hkdf_salt=salt, nonce=nonce, ciphertext=ct)


def _open_encrypted_packet(shared_secret: bytes, packet: WireCipherPacket) -> str:
    """Trích xuất salt và nonce từ gói tin nhận được để dẫn xuất khóa AES-256 và giải mã."""
    key = _derive_aes_key(shared_secret, packet.hkdf_salt)
    return AESGCM(key).decrypt(packet.nonce, packet.ciphertext, None).decode("utf-8")


def simulate_mitm_attack(
    message: str = "Chuyen khoan 10.000.000 VND den tai khoan Bob.",
    tampered_message: str = "Chuyen khoan 99.000.000 VND den tai khoan Mallory!",
) -> MITMAttackResult:
    """
    Thực thi kịch bản tấn công MITM 8 bước giữa Alice, Mallory và Bob:
    1. Alice sinh khóa ECDH và gửi Q_A cho Bob.
    2. Mallory chặn Q_A.
    3. Mallory gửi khóa giả mạo Q_M1 cho Bob.
    4. Bob sinh khóa ECDH và gửi Q_B cho Alice.
    5. Mallory chặn Q_B và gửi khóa giả mạo Q_M2 cho Alice.
    6. Mallory tính 2 shared secret riêng: S_MA (với Alice) và S_MB (với Bob).
    7. Alice và Bob đều tưởng đang dùng chung khóa với nhau, nhưng thực chất S_Alice != S_Bob.
    8. Alice gửi gói tin mã hóa (salt_1, nonce_1, ct_1); Mallory chặn, giải mã đọc bản rõ,
       sửa nội dung và mã hóa lại thành gói tin mới (salt_2, nonce_2, ct_2) gửi cho Bob.
    """
    alice = _ECDHNode("Alice")
    bob = _ECDHNode("Bob")
    mallory_to_alice = _ECDHNode("Mallory_for_Alice")
    mallory_to_bob = _ECDHNode("Mallory_for_Bob")

    # Bước 1-5: Mallory chặn và thay thế khóa công khai trên kênh truyền
    q_a_original = alice.pub_bytes
    q_b_original = bob.pub_bytes
    q_m_for_bob = mallory_to_bob.pub_bytes
    q_m_for_alice = mallory_to_alice.pub_bytes

    # Bước 6: Tính shared secret tại từng bên
    s_alice = alice.derive_shared(q_m_for_alice)
    s_bob = bob.derive_shared(q_m_for_bob)
    s_mallory_alice = mallory_to_alice.derive_shared(q_a_original)
    s_mallory_bob = mallory_to_bob.derive_shared(q_b_original)

    alice_bob_match = s_alice == s_bob
    mallory_matches_both = (s_alice == s_mallory_alice) and (s_bob == s_mallory_bob)

    # Bước 7-8: Alice đóng gói tin mật gửi đi; Mallory chặn giải mã rồi đóng gói lại gửi Bob
    packet_from_alice = _build_encrypted_packet(s_alice, message)
    intercepted_text = _open_encrypted_packet(s_mallory_alice, packet_from_alice)

    packet_from_mallory = _build_encrypted_packet(s_mallory_bob, tampered_message)
    bob_received = _open_encrypted_packet(s_bob, packet_from_mallory)

    lines = [
        "=" * 72,
        "MÔ PHỎNG TẤN CÔNG MITM VÀO ECDH KHÔNG XÁC THỰC (CỤC BỘ)",
        "=" * 72,
        "[Bước 1-2] Alice gửi khóa công khai Q_A nhưng bị Mallory chặn:",
        f"  Q_A gốc (65B)             : {q_a_original.hex()[:48]}...",
        "[Bước 3] Mallory thay thế bằng khóa của mình gửi cho Bob:",
        f"  Q_M -> Bob (65B)          : {q_m_for_bob.hex()[:48]}...",
        "[Bước 4-5] Bob gửi Q_B nhưng bị Mallory chặn và thay thế gửi cho Alice:",
        f"  Q_B gốc (65B)             : {q_b_original.hex()[:48]}...",
        f"  Q_M -> Alice (65B)        : {q_m_for_alice.hex()[:48]}...",
        "",
        "[Bước 6] So sánh Shared Secret (32 bytes) tại các bên:",
        f"  S_Alice                   : {s_alice.hex()}",
        f"  S_Mallory_với_Alice       : {s_mallory_alice.hex()}",
        f"  S_Bob                     : {s_bob.hex()}",
        f"  S_Mallory_với_Bob         : {s_mallory_bob.hex()}",
        f"  => S_Alice == S_Bob?      : {'CÓ' if alice_bob_match else 'KHÔNG (Hai bên KHÔNG có chung khóa!)'}",
        f"  => Mallory khớp cả 2 bên? : {'CÓ (MITM thành công!)' if mallory_matches_both else 'KHÔNG'}",
        "",
        "[Bước 7-8] Truyền gói tin mã hóa (salt || nonce || ciphertext) qua kênh bị đánh chặn:",
        f"  Alice gửi bản rõ          : {message}",
        f"  Gói tin Alice (salt 16B)  : {packet_from_alice.hkdf_salt.hex()}",
        f"  Mallory giải mã đọc được  : {intercepted_text}",
        f"  Mallory sửa & mã hóa lại  : {tampered_message}",
        f"  Gói tin Mallory (salt 16B): {packet_from_mallory.hkdf_salt.hex()}",
        f"  Bob nhận và giải mã được  : {bob_received}",
        "",
        "KẾT LUẬN: ECDH không xác thực hoàn toàn mất an toàn trước kẻ tấn công chủ động (MITM).",
    ]
    log_text = "\n".join(lines)

    return MITMAttackResult(
        alice_original_pub=q_a_original,
        bob_original_pub=q_b_original,
        mallory_fake_pub_for_bob=q_m_for_bob,
        mallory_fake_pub_for_alice=q_m_for_alice,
        alice_shared_secret=s_alice,
        bob_shared_secret=s_bob,
        mallory_secret_with_alice=s_mallory_alice,
        mallory_secret_with_bob=s_mallory_bob,
        alice_bob_secrets_match=alice_bob_match,
        mallory_matches_both=mallory_matches_both,
        original_message=message,
        mallory_intercepted_plaintext=intercepted_text,
        mallory_modified_plaintext=tampered_message,
        bob_received_plaintext=bob_received,
        log_text=log_text,
    )


def run_demo(
    save_evidence: bool = True,
    message: str = "Chuyen khoan 10.000.000 VND den tai khoan Bob.",
    tampered_message: str = "Chuyen khoan 99.000.000 VND den tai khoan Mallory!",
) -> MITMAttackResult:
    """Chạy mô phỏng tấn công MITM và lưu log minh chứng."""
    configure_utf8_console()
    ensure_directories()
    print(format_threat_model_report())
    print()
    result = simulate_mitm_attack(message=message, tampered_message=tampered_message)
    print(result.log_text)

    if save_evidence:
        log_path = LOGS_DIR / "mitm_attack_log.txt"
        log_path.write_text(
            format_threat_model_report() + "\n\n" + result.log_text,
            encoding="utf-8",
        )
        print(f"\n[Minh chứng] Đã lưu log mô phỏng MITM tại: {log_path}")
    return result


if __name__ == "__main__":
    run_demo()
