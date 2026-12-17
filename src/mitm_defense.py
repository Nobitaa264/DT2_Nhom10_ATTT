"""
Module phòng chống tấn công MITM trong ECDH bằng chữ ký số ECDSA gắn ngữ cảnh phiên.
Tác giả: Nguyễn Đình Minh Đạt - 3120224028 (Thành viên 6 – Bảo mật giao thức, MITM và Phòng chống).

Cơ chế bảo vệ:
1. Alice và Bob sở hữu cặp khóa ký dài hạn ECDSA (P-256 + SHA-256).
   Trong chế độ demo chuẩn, khóa thử nghiệm được nạp từ `data/demo_keys/` và đối chiếu
   fingerprint SHA-256 với tệp `demo_fingerprints.txt` (ghi rõ "chỉ dùng để demo").
2. Thông điệp trao đổi khóa được ký gắn chặt với ngữ cảnh có tiền tố độ dài 4-byte:
   (protocol_tag, session_id, sender_id, receiver_id, role, ephemeral_public_key_bytes)
   để chống thay thế khóa và chống tái sử dụng chữ ký sai ngữ cảnh.
3. Mỗi bên duy trì bộ nhớ phiên đã sử dụng (`_used_peer_sessions`) để chống tấn công
   phát lại gói tin khóa (Stateful Replay Protection), và gắn số thứ tự bản tin (`seq_no`)
   vào AAD của AES-GCM.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config.settings import (
    AES_GCM_NONCE_BYTES,
    AES_KEY_SIZE_BYTES,
    DEMO_KEYS_DIR,
    LOGS_DIR,
    configure_utf8_console,
    ensure_directories,
)
from src.threat_model import format_comparison_table

DEMO_KEY_HEADER_COMMENT = (
    "# CẢNH BÁO: KHÓA THỬ NGHIỆM SINH RIÊNG CHO ĐỀ TÀI 10 - CHỈ DÙNG ĐỂ DEMO\n"
    "# FOR ACADEMIC DEMONSTRATION ONLY - DO NOT USE IN PRODUCTION\n"
)


class MITMDetectedError(Exception):
    """Ngoại lệ được ném ra khi phát hiện chữ ký ECDSA, fingerprint hoặc phiên không hợp lệ."""


@dataclass
class SignedKeyMessage:
    """Gói tin trao đổi khóa ECDH đã được ký số ECDSA."""

    session_id: str
    sender_id: str
    receiver_id: str
    role: str
    ephemeral_pub_bytes: bytes
    signature: bytes


@dataclass
class AuthenticatedCipherPacket:
    """Gói tin dữ liệu sau khi thiết lập khóa xác thực (gồm salt HKDF, seq_no, nonce, ciphertext)."""

    session_id: str
    seq_no: int
    hkdf_salt: bytes
    nonce: bytes
    ciphertext: bytes


@dataclass
class DefenseSimulationResult:
    """Kết quả chạy thử nghiệm phòng chống MITM bằng ECDSA."""

    mitm_blocked: bool
    mitm_error_message: str
    replay_blocked: bool
    clean_session_succeeded: bool
    shared_secrets_match: bool
    used_demo_keys_dir: bool
    alice_fingerprint: str
    bob_fingerprint: str
    decrypted_message: str
    log_text: str


def compute_public_key_fingerprint(public_key: ec.EllipticCurvePublicKey) -> str:
    """Tính fingerprint SHA-256 (32 ký tự hex đầu định dạng XXXX:...) của khóa công khai định danh."""
    pub_der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashlib.sha256(pub_der).hexdigest()
    return ":".join(digest[i : i + 4] for i in range(0, 32, 4)).upper()


def ensure_and_load_demo_identity_keys(
    keys_dir: Path = DEMO_KEYS_DIR,
) -> Tuple[
    Dict[str, ec.EllipticCurvePrivateKey],
    Dict[str, ec.EllipticCurvePublicKey],
    Dict[str, str],
]:
    """
    Nạp cặp khóa định danh thử nghiệm của Alice và Bob cùng bảng fingerprint từ `data/demo_keys/`.
    Nếu chưa có đủ cặp khóa thử nghiệm đồng bộ, hàm tự động khởi tạo khóa thử nghiệm mới và ghi chú
    rõ "chỉ dùng để demo" (không hard-code bất kỳ khóa nào trong mã nguồn).
    """
    keys_dir.mkdir(parents=True, exist_ok=True)
    parties = ("alice", "bob")
    fp_file = keys_dir / "demo_fingerprints.txt"
    readme_file = keys_dir / "README_DEMO_KEYS.txt"

    need_generate = not fp_file.exists()
    for name in parties:
        priv_path = keys_dir / f"{name}_demo_identity_priv.pem"
        pub_path = keys_dir / f"{name}_demo_identity_pub.pem"
        if not priv_path.exists() or not pub_path.exists():
            need_generate = True
            break

    if need_generate:
        fp_lines = [
            "FINGERPRINT SHA-256 KHÓA ĐỊNH DANH MẪU (CHỈ DÙNG ĐỂ DEMO)",
            "=" * 64,
        ]
        for name in parties:
            priv = ec.generate_private_key(ec.SECP256R1())
            pub = priv.public_key()
            priv_pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            pub_pem = pub.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            (keys_dir / f"{name}_demo_identity_priv.pem").write_bytes(
                DEMO_KEY_HEADER_COMMENT.encode("utf-8") + priv_pem
            )
            (keys_dir / f"{name}_demo_identity_pub.pem").write_bytes(
                DEMO_KEY_HEADER_COMMENT.encode("utf-8") + pub_pem
            )
            fp_str = compute_public_key_fingerprint(pub)
            fp_lines.append(f"{name.capitalize():<6}: {fp_str}")

        fp_file.write_text("\n".join(fp_lines) + "\n", encoding="utf-8")
        readme_file.write_text(
            "========================================================================\n"
            "CẢNH BÁO: CHỈ DÙNG ĐỂ DEMO (FOR DEMONSTRATION PURPOSES ONLY)\n"
            "========================================================================\n\n"
            "Các tệp khóa trong thư mục `data/demo_keys/` là khóa thử nghiệm sinh riêng\n"
            "cho Đề tài 10 (môn An toàn Thông tin), CHỈ DÙNG ĐỂ DEMO.\n\n"
            "- KHÔNG sử dụng các khóa này trong bất kỳ hệ thống thực tế nào.\n"
            "- Mã nguồn KHÔNG hard-code khóa bí mật; module `src/mitm_defense.py` nạp\n"
            "  các khóa định danh mẫu này và đối chiếu với `demo_fingerprints.txt` để\n"
            "  minh chứng cơ chế phân phối & xác thực khóa công khai ngoài băng.\n"
            "- Khóa trao đổi ECDH của mỗi phiên luôn được sinh ngẫu nhiên mới (ephemeral).\n\n"
            "Danh sách tệp thử nghiệm:\n"
            "- alice_demo_identity_priv.pem / alice_demo_identity_pub.pem\n"
            "- bob_demo_identity_priv.pem   / bob_demo_identity_pub.pem\n"
            "- demo_fingerprints.txt (bảng đối chiếu fingerprint SHA-256 tin cậy)\n",
            encoding="utf-8",
        )

    priv_map: Dict[str, ec.EllipticCurvePrivateKey] = {}
    pub_map: Dict[str, ec.EllipticCurvePublicKey] = {}
    for name in parties:
        priv_bytes = (keys_dir / f"{name}_demo_identity_priv.pem").read_bytes()
        pub_bytes = (keys_dir / f"{name}_demo_identity_pub.pem").read_bytes()
        loaded_priv = serialization.load_pem_private_key(priv_bytes, password=None)
        loaded_pub = serialization.load_pem_public_key(pub_bytes)
        if not isinstance(loaded_priv, ec.EllipticCurvePrivateKey) or not isinstance(
            loaded_pub, ec.EllipticCurvePublicKey
        ):
            raise ValueError(f"Tệp khóa demo của {name} không đúng định dạng EC P-256.")
        priv_map[name.capitalize()] = loaded_priv
        pub_map[name.capitalize()] = loaded_pub

    trusted_fps: Dict[str, str] = {}
    for raw_line in fp_file.read_text(encoding="utf-8").splitlines():
        if ":" in raw_line and not raw_line.startswith("="):
            left, right = raw_line.split(":", 1)
            key_name = left.strip()
            if key_name in ("Alice", "Bob"):
                trusted_fps[key_name] = right.strip()

    return priv_map, pub_map, trusted_fps


def verify_trusted_fingerprint(
    party_name: str,
    candidate_pub: ec.EllipticCurvePublicKey,
    expected_fingerprint: str,
) -> None:
    """Đối chiếu fingerprint SHA-256 thực tế của khóa công khai với bản ghi tin cậy ngoài băng."""
    actual_fp = compute_public_key_fingerprint(candidate_pub)
    if actual_fp != expected_fingerprint.strip().upper():
        raise MITMDetectedError(
            f"Fingerprint khóa định danh của {party_name} KHÔNG KHỚP với bản ghi tin cậy! "
            f"(Kỳ vọng {expected_fingerprint}, nhận được {actual_fp})"
        )


class AuthenticatedParty:
    """
    Thực thể tham gia giao thức ECDH có xác thực bằng chữ ký số ECDSA.
    Mỗi thực thể giữ một khóa ký định danh dài hạn (Identity Key), sinh khóa ECDH
    tạm thời (Ephemeral Key) cho từng phiên và lưu lịch sử phiên để chống phát lại.
    """

    def __init__(
        self,
        party_id: str,
        identity_private_key: Optional[ec.EllipticCurvePrivateKey] = None,
    ) -> None:
        self.party_id = party_id
        self._identity_priv = (
            identity_private_key
            if identity_private_key is not None
            else ec.generate_private_key(ec.SECP256R1())
        )
        self.identity_pub = self._identity_priv.public_key()
        self._used_peer_sessions: Set[Tuple[str, str, str]] = set()

    def get_identity_fingerprint(self) -> str:
        """Tính fingerprint SHA-256 của khóa công khai định danh."""
        return compute_public_key_fingerprint(self.identity_pub)

    @staticmethod
    def build_signed_payload(
        session_id: str,
        sender_id: str,
        receiver_id: str,
        role: str,
        ephemeral_pub_bytes: bytes,
    ) -> bytes:
        """
        Tạo dữ liệu chuẩn để ký, gắn chặt danh tính, vai trò, phiên và khóa ECDH.
        Sử dụng tiền tố độ dài 4-byte (big-endian) để tránh nhập nhằng ranh giới giữa các trường.
        """
        parts = [
            b"DeTai10-ECDH-ECDSA-v1",
            session_id.encode("utf-8"),
            sender_id.encode("utf-8"),
            receiver_id.encode("utf-8"),
            role.encode("utf-8"),
            ephemeral_pub_bytes,
        ]
        encoded = bytearray()
        for part in parts:
            encoded.extend(len(part).to_bytes(4, byteorder="big"))
            encoded.extend(part)
        return bytes(encoded)

    def create_signed_ephemeral_key(
        self,
        session_id: str,
        receiver_id: str,
        role: str,
    ) -> Tuple[ec.EllipticCurvePrivateKey, SignedKeyMessage]:
        """Sinh khóa ECDH tạm thời và ký thông tin gắn ngữ cảnh bằng khóa định danh ECDSA."""
        eph_priv = ec.generate_private_key(ec.SECP256R1())
        eph_pub_bytes = eph_priv.public_key().public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint,
        )
        payload = self.build_signed_payload(
            session_id=session_id,
            sender_id=self.party_id,
            receiver_id=receiver_id,
            role=role,
            ephemeral_pub_bytes=eph_pub_bytes,
        )
        signature = self._identity_priv.sign(payload, ec.ECDSA(hashes.SHA256()))
        msg = SignedKeyMessage(
            session_id=session_id,
            sender_id=self.party_id,
            receiver_id=receiver_id,
            role=role,
            ephemeral_pub_bytes=eph_pub_bytes,
            signature=signature,
        )
        return eph_priv, msg

    def verify_and_compute_shared(
        self,
        own_eph_priv: ec.EllipticCurvePrivateKey,
        peer_msg: SignedKeyMessage,
        trusted_peer_identity_pub: ec.EllipticCurvePublicKey,
        expected_session_id: str,
        expected_sender_id: str,
        expected_role: str,
    ) -> bytes:
        """
        Xác minh ngữ cảnh, kiểm tra chống phát lại (stateful replay cache) và xác minh
        chữ ký ECDSA trước khi chấp nhận khóa ECDH của đối phương.
        Ném `MITMDetectedError` nếu bất kỳ kiểm tra nào thất bại.
        """
        if peer_msg.session_id != expected_session_id:
            raise MITMDetectedError("Sai session_id: nghi ngờ tấn công phát lại chéo phiên!")
        if peer_msg.sender_id != expected_sender_id or peer_msg.receiver_id != self.party_id:
            raise MITMDetectedError("Sai danh tính người gửi/người nhận trong gói tin khóa!")
        if peer_msg.role != expected_role:
            raise MITMDetectedError("Sai vai trò (role) trong phiên trao đổi khóa!")

        replay_token = (peer_msg.session_id, peer_msg.sender_id, peer_msg.role)
        if replay_token in self._used_peer_sessions:
            raise MITMDetectedError(
                f"Phát hiện tấn công phát lại (Replay Attack): gói tin khóa của phiên {peer_msg.session_id} đã được xử lý trước đó!"
            )

        payload = self.build_signed_payload(
            session_id=peer_msg.session_id,
            sender_id=peer_msg.sender_id,
            receiver_id=peer_msg.receiver_id,
            role=peer_msg.role,
            ephemeral_pub_bytes=peer_msg.ephemeral_pub_bytes,
        )

        try:
            trusted_peer_identity_pub.verify(
                peer_msg.signature,
                payload,
                ec.ECDSA(hashes.SHA256()),
            )
        except InvalidSignature as exc:
            raise MITMDetectedError(
                f"Xác minh chữ ký ECDSA của {expected_sender_id} THẤT BẠI! "
                "Khóa công khai ECDH đã bị thay thế hoặc chữ ký giả mạo."
            ) from exc

        try:
            peer_eph_pub = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(),
                peer_msg.ephemeral_pub_bytes,
            )
        except ValueError as exc:
            raise MITMDetectedError("Khóa công khai ECDH của đối phương không nằm trên P-256!") from exc

        # Đánh dấu phiên hợp lệ đã sử dụng để chặn mọi nỗ lực phát lại về sau
        self._used_peer_sessions.add(replay_token)
        return own_eph_priv.exchange(ec.ECDH(), peer_eph_pub)


def simulate_mitm_defense(
    message: str = "Giao dich da duoc xac thuc an toan bang ECDSA + ECDH.",
    use_demo_keys: bool = True,
    keys_dir: Path = DEMO_KEYS_DIR,
) -> DefenseSimulationResult:
    """
    Mô phỏng 3 thử nghiệm bảo mật trên mô hình ECDH có xác thực ECDSA:
    - Bước 0: Nạp khóa định danh mẫu từ `data/demo_keys/` và đối chiếu fingerprint SHA-256.
    - Thử nghiệm 1: Mallory thay thế khóa công khai ECDH của Alice => Bị Bob phát hiện và từ chối.
    - Thử nghiệm 2: Phiên hợp lệ giữa Alice và Bob => Xác minh thành công, mã hóa AES-GCM an toàn.
    - Thử nghiệm 3: Mallory phát lại (Replay) đúng gói tin đã ký hợp lệ của Alice => Bị bộ nhớ phiên từ chối.
    """
    if use_demo_keys:
        priv_map, pub_map, trusted_fps = ensure_and_load_demo_identity_keys(keys_dir)
        verify_trusted_fingerprint("Alice", pub_map["Alice"], trusted_fps["Alice"])
        verify_trusted_fingerprint("Bob", pub_map["Bob"], trusted_fps["Bob"])
        alice = AuthenticatedParty("Alice", identity_private_key=priv_map["Alice"])
        bob = AuthenticatedParty("Bob", identity_private_key=priv_map["Bob"])
        trusted_alice_pub = pub_map["Alice"]
        trusted_bob_pub = pub_map["Bob"]
    else:
        alice = AuthenticatedParty("Alice")
        bob = AuthenticatedParty("Bob")
        trusted_alice_pub = alice.identity_pub
        trusted_bob_pub = bob.identity_pub

    mallory = AuthenticatedParty("Mallory")
    session_id = "SESSION-" + secrets.token_hex(6).upper()

    # --- THỬ NGHIỆM 1: MALLORY TẤN CÔNG THAY THẾ KHÓA ---
    alice_eph_priv, alice_signed_msg = alice.create_signed_ephemeral_key(
        session_id=session_id,
        receiver_id="Bob",
        role="INITIATOR",
    )
    bob_eph_priv_1, _ = bob.create_signed_ephemeral_key(
        session_id=session_id,
        receiver_id="Alice",
        role="RESPONDER",
    )

    _, mallory_msg = mallory.create_signed_ephemeral_key(
        session_id=session_id,
        receiver_id="Bob",
        role="INITIATOR",
    )
    forged_msg = SignedKeyMessage(
        session_id=session_id,
        sender_id="Alice",  # Mallory mạo danh Alice
        receiver_id="Bob",
        role="INITIATOR",
        ephemeral_pub_bytes=mallory_msg.ephemeral_pub_bytes,
        signature=mallory_msg.signature,
    )

    mitm_blocked = False
    mitm_error_msg = ""
    try:
        bob.verify_and_compute_shared(
            own_eph_priv=bob_eph_priv_1,
            peer_msg=forged_msg,
            trusted_peer_identity_pub=trusted_alice_pub,
            expected_session_id=session_id,
            expected_sender_id="Alice",
            expected_role="INITIATOR",
        )
    except MITMDetectedError as err:
        mitm_blocked = True
        mitm_error_msg = str(err)

    # --- THỬ NGHIỆM 2: PHIÊN HỢP LỆ KHÔNG BỊ CAN THIỆP ---
    bob_eph_priv_2, bob_signed_msg = bob.create_signed_ephemeral_key(
        session_id=session_id,
        receiver_id="Alice",
        role="RESPONDER",
    )

    shared_bob = bob.verify_and_compute_shared(
        own_eph_priv=bob_eph_priv_2,
        peer_msg=alice_signed_msg,
        trusted_peer_identity_pub=trusted_alice_pub,
        expected_session_id=session_id,
        expected_sender_id="Alice",
        expected_role="INITIATOR",
    )
    shared_alice = alice.verify_and_compute_shared(
        own_eph_priv=alice_eph_priv,
        peer_msg=bob_signed_msg,
        trusted_peer_identity_pub=trusted_bob_pub,
        expected_session_id=session_id,
        expected_sender_id="Bob",
        expected_role="RESPONDER",
    )

    secrets_match = shared_alice == shared_bob

    # Alice tạo gói tin mã hóa kèm hkdf_salt, nonce và seq_no=1 trong AAD gửi sang Bob
    hkdf_salt = secrets.token_bytes(16)
    seq_no = 1
    key_alice = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE_BYTES,
        salt=hkdf_salt,
        info=session_id.encode("utf-8"),
    ).derive(shared_alice)

    nonce = secrets.token_bytes(AES_GCM_NONCE_BYTES)
    aad = f"{session_id}|seq={seq_no}|Alice->Bob".encode("utf-8")
    ciphertext = AESGCM(key_alice).encrypt(nonce, message.encode("utf-8"), aad)
    packet = AuthenticatedCipherPacket(
        session_id=session_id,
        seq_no=seq_no,
        hkdf_salt=hkdf_salt,
        nonce=nonce,
        ciphertext=ciphertext,
    )

    # Bob dẫn xuất khóa từ hkdf_salt trong gói tin nhận được và xác thực AAD + giải mã
    key_bob = HKDF(
        algorithm=hashes.SHA256(),
        length=AES_KEY_SIZE_BYTES,
        salt=packet.hkdf_salt,
        info=packet.session_id.encode("utf-8"),
    ).derive(shared_bob)
    expected_aad = f"{packet.session_id}|seq={packet.seq_no}|Alice->Bob".encode("utf-8")
    decrypted = AESGCM(key_bob).decrypt(packet.nonce, packet.ciphertext, expected_aad).decode("utf-8")

    # --- THỬ NGHIỆM 3: MALLORY PHÁT LẠI GÓI TIN KHÓA ĐÃ HỢP LỆ CỦA ALICE ---
    replay_blocked = False
    try:
        bob.verify_and_compute_shared(
            own_eph_priv=bob_eph_priv_2,
            peer_msg=alice_signed_msg,
            trusted_peer_identity_pub=trusted_alice_pub,
            expected_session_id=session_id,
            expected_sender_id="Alice",
            expected_role="INITIATOR",
        )
    except MITMDetectedError:
        replay_blocked = True

    clean_succeeded = secrets_match and (decrypted == message)
    alice_fp = alice.get_identity_fingerprint()
    bob_fp = bob.get_identity_fingerprint()

    lines = [
        "=" * 72,
        "MÔ PHỎNG PHÒNG CHỐNG MITM BẰNG CHỮ KÝ SỐ ECDSA (GẮN NGỮ CẢNH PHIÊN)",
        "=" * 72,
        f"Phiên giao tiếp (Session ID)    : {session_id}",
        f"Nguồn khóa định danh tin cậy    : {'data/demo_keys/ (đã đối chiếu demo_fingerprints.txt)' if use_demo_keys else 'Sinh tạm thời trong RAM'}",
        f"Fingerprint khóa định danh Alice: {alice_fp}",
        f"Fingerprint khóa định danh Bob  : {bob_fp}",
        "",
        "[Thử nghiệm 1] Mallory thay thế khóa ECDH của Alice bằng khóa của Mallory:",
        f"  Kết quả xác minh tại Bob : {'ĐÃ PHÁT HIỆN & TỪ CHỐI' if mitm_blocked else 'THẤT BẠI'}",
        f"  Thông báo hệ thống       : {mitm_error_msg}",
        "  Hành động                : Hủy phiên ngay lập tức, không thiết lập shared secret.",
        "",
        "[Thử nghiệm 2] Giao tiếp hợp lệ giữa Alice và Bob (không có giả mạo):",
        "  Bob xác minh chữ ký Alice: HỢP LỆ",
        "  Alice xác minh chữ ký Bob: HỢP LỆ",
        f"  Shared secret khớp nhau  : {'CÓ (32 bytes)' if secrets_match else 'KHÔNG'}",
        f"  Gói tin dữ liệu (seq={packet.seq_no})  : salt={packet.hkdf_salt.hex()[:24]}..., nonce={packet.nonce.hex()}",
        f"  Bản rõ gửi đi            : {message}",
        f"  Bản rõ Bob giải mã được  : {decrypted}",
        "",
        "[Thử nghiệm 3] Mallory phát lại (Replay) đúng gói tin khóa hợp lệ cũ của Alice:",
        f"  Kết quả kiểm tra tại Bob : {'ĐÃ CHẶN PHÁT LẠI (Replay Blocked)' if replay_blocked else 'THẤT BẠI'}",
        "",
        format_comparison_table(),
        "",
        "LƯU Ý QUAN TRỌNG: ECDSA chỉ bảo vệ được ECDH khi khóa công khai xác minh",
        "của đối phương đã được tin cậy trước (qua CA/PKI hoặc kiểm tra fingerprint ngoài băng).",
    ]
    log_text = "\n".join(lines)

    return DefenseSimulationResult(
        mitm_blocked=mitm_blocked,
        mitm_error_message=mitm_error_msg,
        replay_blocked=replay_blocked,
        clean_session_succeeded=clean_succeeded,
        shared_secrets_match=secrets_match,
        used_demo_keys_dir=use_demo_keys,
        alice_fingerprint=alice_fp,
        bob_fingerprint=bob_fp,
        decrypted_message=decrypted,
        log_text=log_text,
    )


def run_demo(
    save_evidence: bool = True,
    message: str = "Giao dich da duoc xac thuc an toan bang ECDSA + ECDH.",
) -> DefenseSimulationResult:
    """Chạy mô phỏng phòng chống MITM bằng ECDSA và lưu log minh chứng."""
    configure_utf8_console()
    ensure_directories()
    result = simulate_mitm_defense(message=message, use_demo_keys=True)
    print(result.log_text)

    if save_evidence:
        log_path = LOGS_DIR / "mitm_defense_log.txt"
        log_path.write_text(result.log_text, encoding="utf-8")
        print(f"\n[Minh chứng] Đã lưu log phòng chống MITM tại: {log_path}")
    return result


if __name__ == "__main__":
    run_demo()
