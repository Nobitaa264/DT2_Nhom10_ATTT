========================================================================
CẢNH BÁO: CHỈ DÙNG ĐỂ DEMO (FOR DEMONSTRATION PURPOSES ONLY)
========================================================================

Các tệp khóa trong thư mục `data/demo_keys/` là khóa thử nghiệm sinh riêng
cho Đề tài 10 (môn An toàn Thông tin), CHỈ DÙNG ĐỂ DEMO.

- KHÔNG sử dụng các khóa này trong bất kỳ hệ thống thực tế nào.
- Mã nguồn KHÔNG hard-code khóa bí mật; module `src/mitm_defense.py` nạp
  các khóa định danh mẫu này và đối chiếu với `demo_fingerprints.txt` để
  minh chứng cơ chế phân phối & xác thực khóa công khai ngoài băng.
- Khóa trao đổi ECDH của mỗi phiên luôn được sinh ngẫu nhiên mới (ephemeral).

Danh sách tệp thử nghiệm:
- alice_demo_identity_priv.pem / alice_demo_identity_pub.pem
- bob_demo_identity_priv.pem   / bob_demo_identity_pub.pem
- demo_fingerprints.txt (bảng đối chiếu fingerprint SHA-256 tin cậy)
