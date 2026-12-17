"""
Kiểm thử mô phỏng tấn công MITM vào ECDH không xác thực.
Tác giả: Nguyễn Đình Minh Đạt - 3120224028 (Thành viên 6 – Bảo mật giao thức, MITM và Phòng chống).
"""

from src.mitm_attack import simulate_mitm_attack


def test_tc13_mitm_succeeds_on_unauthenticated_ecdh() -> None:
    """
    TC-13: MITM thành công trong mô hình ECDH không xác thực.
    Đầu vào: Kịch bản Alice - Mallory - Bob, bản tin gốc và bản tin bị Mallory sửa.
    Mong đợi:
    - S_Alice != S_Bob (hai bên không có chung khóa).
    - S_Alice == S_Mallory_A và S_Bob == S_Mallory_B.
    - Mallory giải mã được bản tin gốc của Alice và thay thế bằng bản tin giả gửi Bob.
    """
    original = "Chuyen 5 trieu cho Bob."
    forged = "Chuyen 50 trieu cho Mallory!"
    res = simulate_mitm_attack(message=original, tampered_message=forged)

    assert res.alice_bob_secrets_match is False
    assert res.alice_shared_secret != res.bob_shared_secret
    assert res.mallory_matches_both is True
    assert res.alice_shared_secret == res.mallory_secret_with_alice
    assert res.bob_shared_secret == res.mallory_secret_with_bob
    assert res.mallory_intercepted_plaintext == original
    assert res.bob_received_plaintext == forged
