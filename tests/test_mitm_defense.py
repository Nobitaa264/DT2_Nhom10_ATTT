"""
Kiểm thử cơ chế phòng chống MITM bằng chữ ký số ECDSA gắn ngữ cảnh phiên,
xác thực fingerprint từ `data/demo_keys/` và chống tấn công phát lại (Replay Attack).
Tác giả: Nguyễn Đình Minh Đạt - 3120224028 (Thành viên 6 – Bảo mật giao thức, MITM và Phòng chống).
"""

from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from src.mitm_defense import (
    AuthenticatedParty,
    MITMDetectedError,
    SignedKeyMessage,
    ensure_and_load_demo_identity_keys,
    simulate_mitm_defense,
    verify_trusted_fingerprint,
)


def test_tc14_valid_ecdsa_signature_allows_secure_ecdh() -> None:
    """
    TC-14: Chữ ký ECDSA hợp lệ cho phép thiết lập ECDH an toàn và chặn được giả mạo trong mô phỏng.
    Mong đợi: Phiên hợp lệ thành công, S_Alice == S_Bob; thử nghiệm MITM và Replay đều bị chặn.
    """
    res = simulate_mitm_defense("Thong diep an toan", use_demo_keys=False)
    assert res.mitm_blocked is True
    assert res.replay_blocked is True
    assert res.clean_session_succeeded is True
    assert res.shared_secrets_match is True
    assert res.decrypted_message == "Thong diep an toan"


def test_tc15_tampered_ecdsa_signature_or_wrong_context_rejected() -> None:
    """
    TC-15: Chữ ký ECDSA bị sửa đổi, khóa bị thay thế hoặc sai ngữ cảnh đều bị từ chối.
    """
    alice = AuthenticatedParty("Alice")
    bob = AuthenticatedParty("Bob")
    session_id = "SESSION-TEST-01"

    alice_eph, alice_msg = alice.create_signed_ephemeral_key(session_id, "Bob", "INITIATOR")
    bob_eph, _ = bob.create_signed_ephemeral_key(session_id, "Alice", "RESPONDER")

    # Trường hợp 1: Sửa 1 byte trong chữ ký
    bad_sig = bytearray(alice_msg.signature)
    bad_sig[0] ^= 0xFF
    tampered_sig_msg = SignedKeyMessage(
        session_id=alice_msg.session_id,
        sender_id=alice_msg.sender_id,
        receiver_id=alice_msg.receiver_id,
        role=alice_msg.role,
        ephemeral_pub_bytes=alice_msg.ephemeral_pub_bytes,
        signature=bytes(bad_sig),
    )
    with pytest.raises(MITMDetectedError):
        bob.verify_and_compute_shared(bob_eph, tampered_sig_msg, alice.identity_pub, session_id, "Alice", "INITIATOR")

    # Trường hợp 2: Tái sử dụng chữ ký sang session_id khác
    with pytest.raises(MITMDetectedError):
        bob.verify_and_compute_shared(bob_eph, alice_msg, alice.identity_pub, "SESSION-OTHER", "Alice", "INITIATOR")

    # Trường hợp 3: Mallory thay đổi khóa công khai ECDH nhưng giữ chữ ký cũ của Alice
    mallory_eph = ec.generate_private_key(ec.SECP256R1())
    mallory_pub_bytes = mallory_eph.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    replaced_key_msg = SignedKeyMessage(
        session_id=alice_msg.session_id,
        sender_id=alice_msg.sender_id,
        receiver_id=alice_msg.receiver_id,
        role=alice_msg.role,
        ephemeral_pub_bytes=mallory_pub_bytes,
        signature=alice_msg.signature,
    )
    with pytest.raises(MITMDetectedError):
        bob.verify_and_compute_shared(bob_eph, replaced_key_msg, alice.identity_pub, session_id, "Alice", "INITIATOR")

    # Kiểm tra chữ ký gốc vẫn hợp lệ khi không bị sửa
    shared_bob = bob.verify_and_compute_shared(bob_eph, alice_msg, alice.identity_pub, session_id, "Alice", "INITIATOR")
    assert len(shared_bob) == 32
    assert alice_eph is not None


def test_tc18_wrong_identity_key_and_edge_messages() -> None:
    """
    TC-18: Xác minh chữ ký bằng sai khóa công khai định danh & kiểm thử thông điệp rỗng/lớn.
    """
    alice = AuthenticatedParty("Alice")
    bob = AuthenticatedParty("Bob")
    mallory = AuthenticatedParty("Mallory")
    session_id = "SESSION-TEST-02"

    _, alice_msg = alice.create_signed_ephemeral_key(session_id, "Bob", "INITIATOR")
    bob_eph, _ = bob.create_signed_ephemeral_key(session_id, "Alice", "RESPONDER")

    with pytest.raises(MITMDetectedError):
        bob.verify_and_compute_shared(bob_eph, alice_msg, mallory.identity_pub, session_id, "Alice", "INITIATOR")

    res_empty = simulate_mitm_defense("", use_demo_keys=False)
    assert res_empty.clean_session_succeeded is True
    assert res_empty.decrypted_message == ""

    large_msg = "A" * 100_000
    res_large = simulate_mitm_defense(large_msg, use_demo_keys=False)
    assert res_large.clean_session_succeeded is True
    assert res_large.decrypted_message == large_msg


def test_tc22_demo_keys_loading_and_fingerprint_verification(tmp_path: Path) -> None:
    """
    TC-22: Kiểm tra tạo/nạp khóa định danh demo từ thư mục `demo_keys` và phát hiện giả mạo fingerprint.
    """
    temp_keys_dir = tmp_path / "demo_keys"
    priv_map, pub_map, trusted_fps = ensure_and_load_demo_identity_keys(temp_keys_dir)

    assert "Alice" in priv_map and "Bob" in priv_map
    assert "Alice" in pub_map and "Bob" in pub_map
    verify_trusted_fingerprint("Alice", pub_map["Alice"], trusted_fps["Alice"])
    verify_trusted_fingerprint("Bob", pub_map["Bob"], trusted_fps["Bob"])

    # Thử truyền sai fingerprint (ví dụ Mallory tráo khóa công khai định danh) => phải bị phát hiện
    with pytest.raises(MITMDetectedError):
        verify_trusted_fingerprint("Alice", pub_map["Bob"], trusted_fps["Alice"])

    res = simulate_mitm_defense("Test with demo keys", use_demo_keys=True, keys_dir=temp_keys_dir)
    assert res.used_demo_keys_dir is True
    assert res.alice_fingerprint == trusted_fps["Alice"]
    assert res.bob_fingerprint == trusted_fps["Bob"]
    assert res.clean_session_succeeded is True


def test_tc23_stateful_replay_attack_rejected() -> None:
    """
    TC-23: Kiểm tra chống tấn công phát lại có trạng thái (Stateful Replay Protection).
    Khi Mallory bắt gói SignedKeyMessage hợp lệ của Alice và gửi lại lần thứ 2 cho cùng phiên,
    Bob phải phát hiện và ném MITMDetectedError.
    """
    alice = AuthenticatedParty("Alice")
    bob = AuthenticatedParty("Bob")
    session_id = "SESSION-REPLAY-01"

    _, alice_msg = alice.create_signed_ephemeral_key(session_id, "Bob", "INITIATOR")
    bob_eph, _ = bob.create_signed_ephemeral_key(session_id, "Alice", "RESPONDER")

    # Lần 1: hợp lệ
    shared = bob.verify_and_compute_shared(bob_eph, alice_msg, alice.identity_pub, session_id, "Alice", "INITIATOR")
    assert len(shared) == 32

    # Lần 2: Mallory phát lại y hệt gói tin cũ => phải bị chặn
    with pytest.raises(MITMDetectedError, match="Replay Attack"):
        bob.verify_and_compute_shared(bob_eph, alice_msg, alice.identity_pub, session_id, "Alice", "INITIATOR")
