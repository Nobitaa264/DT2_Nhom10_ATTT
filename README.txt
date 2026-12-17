================================================================================
DỰ ÁN MÔN AN TOÀN THÔNG TIN (31221010) – ĐỀ TÀI 10 (NHÓM 2)
MẬT MÃ ĐƯỜNG CONG ELLIPTIC (ECC) – ECDH VÀ SO SÁNH ECC VỚI RSA
================================================================================

1. GIỚI THIỆU ĐỀ TÀI
--------------------
Dự án cài đặt, minh họa và đánh giá thực nghiệm các khái niệm cốt lõi của mật mã
đường cong Elliptic (ECC), trực tiếp trả lời câu hỏi trọng tâm của Đề tài 10:
"Với cùng mức an toàn, ECC nhanh và gọn hơn RSA bao nhiêu?"

Nội dung thực hiện bao gồm:
- Công việc 1: Toán học ECC trên trường hữu hạn nguyên tố F_p (cộng điểm, nhân
  đôi, nhân vô hướng Double-and-Add, điểm vô cực O, phần tử đối, kiểm tra Hasse
  bound, lời giải tính tay và vẽ đồ thị tập điểm).
- Công việc 2: Giao thức trao đổi khóa ECDH theo hai phiên bản độc lập:
  + Phiên bản A (`src/ecdh.py`): Tự cài đặt trên đường cong nhỏ kết hợp
    HKDF-SHA256 (chuẩn hóa IKM theo SEC 1) và AES-256-GCM.
  + Phiên bản B (`src/ecdh_lib.py`): Chuẩn thực tế SECP256R1 (NIST P-256) bằng
    thư viện `cryptography` kết hợp HKDF-SHA256 và AES-256-GCM.
- Công việc 3: Đo đạc thực nghiệm hiệu năng (Keygen, Sign, Verify) và kích thước
  (khóa công khai, khóa riêng, chữ ký) giữa ECC P-256 (ECDSA + SHA-256) và
  RSA-3072 (RSA-PSS + SHA-256) kèm thông số cấu hình phần cứng/phần mềm.
- Phần mở rộng (Nhiệm vụ 6): Phân tích mô hình mối đe dọa (Confidentiality,
  Integrity, Authentication, Availability), mô phỏng cục bộ tấn công MITM vào
  ECDH không xác thực và cơ chế phòng chống bằng chữ ký số ECDSA gắn ngữ cảnh
  phiên, đối chiếu khóa định danh mẫu từ `data/demo_keys/` và chống phát lại
  (Stateful Replay Protection).

2. MỤC TIÊU DỰ ÁN
-----------------
- Nắm vững cấu trúc đại số của nhóm điểm trên đường cong Elliptic E(F_p).
- Hiểu quy trình thiết lập khóa ECDH -> HKDF-SHA256 -> AES-256-GCM an toàn.
- Chứng minh bằng số liệu đo thực tế ưu thế tốc độ sinh khóa, tốc độ ký và độ
  gọn dữ liệu của ECC P-256 so với RSA-3072 ở cùng mức an toàn ~128 bit.
- Hiểu rõ lỗ hổng thiếu xác thực thực thể của ECDH thuần túy trước MITM và điều
  kiện tin cậy khóa công khai xác minh khi phòng thủ bằng ECDSA.

3. KIẾN TRÚC CHƯƠNG TRÌNH
-------------------------
Chương trình được tổ chức theo kiến trúc phân lớp, không phụ thuộc vòng:
- Tầng cấu hình (`config/settings.py`): tham số đường cong mẫu (p=17 và p=23),
  tham số benchmark, đường dẫn minh chứng và cấu hình UTF-8 cho Windows Console.
- Tầng toán học (`src/ecc_field.py`): lớp `EllipticCurve`, `Point`, phép toán.
- Tầng giao thức (`src/ecdh.py`, `src/ecdh_lib.py`): ECDH + HKDF + AES-GCM.
- Tầng đánh giá (`src/benchmark.py`): đo đạc thực nghiệm ECC P-256 vs RSA-3072.
- Tầng bảo mật (`src/threat_model.py`, `src/mitm_attack.py`, `src/mitm_defense.py`).
- Tầng trực quan & GUI (`src/visualization.py`, `src/gui.py`): dùng API hướng đối
  tượng `matplotlib.figure.Figure` (an toàn đa luồng) nhúng trực tiếp lên cửa sổ
  Tkinter, hỗ trợ đổi nhanh tham số đường cong (p, a, b) phục vụ vấn đáp.
- Tầng điều phối (`main.py`): khởi chạy GUI (mặc định), menu CLI (`--cli`) hoặc
  chạy tự động toàn bộ demo & kiểm thử (`--run-all`).
- Tầng kiểm thử (`tests/`): 24 test case tự động bằng `pytest` (`TC-01`..`TC-24`).

4. CẤU TRÚC THƯ MỤC
-------------------
DeTai10_ECC_ECDH_RSA/
├── main.py                      # Điểm chạy chính (GUI mặc định, --cli, --run-all)
├── requirements.txt             # Thư viện Python và phiên bản
├── README.txt                   # Tài liệu hướng dẫn cài đặt & tái hiện kết quả
├── .gitignore
├── config/
│   ├── __init__.py
│   └── settings.py              # Tham số cấu hình & xử lý UTF-8 Windows Console
├── src/
│   ├── __init__.py
│   ├── ecc_field.py             # Công việc 1: Toán học ECC trên F_p
│   ├── visualization.py         # Vẽ đồ thị điểm ECC & biểu đồ benchmark (thread-safe)
│   ├── gui.py                   # Giao diện đồ họa Tkinter + tùy chỉnh tham số
│   ├── ecdh.py                  # Công việc 2A: ECDH tự cài đặt (minh họa)
│   ├── ecdh_lib.py              # Công việc 2B: ECDH P-256 thư viện cryptography
│   ├── benchmark.py             # Công việc 3: So sánh ECC P-256 vs RSA-3072
│   ├── threat_model.py          # Nhiệm vụ 6: Mô hình mối đe dọa & bảng so sánh
│   ├── mitm_attack.py           # Nhiệm vụ 6: Mô phỏng tấn công MITM cục bộ
│   └── mitm_defense.py          # Nhiệm vụ 6: Phòng chống MITM & Replay bằng ECDSA
├── tests/
│   ├── __init__.py
│   ├── test_ecc_field.py        # TC-01..TC-07, TC-19: Toán học ECC, Hasse & biên kiểu
│   ├── test_vectors.py          # TC-08..TC-09, TC-24: Vector ECC, RFC 5869 & p=23
│   ├── test_ecdh.py             # TC-10..TC-11, TC-20: ECDH tự viết, AEAD & lỗi miền
│   ├── test_ecdh_lib.py         # TC-12, TC-16..TC-17, TC-21: ECDH P-256, biên 0B/1MB
│   ├── test_mitm.py             # TC-13: Kiểm thử tấn công MITM
│   └── test_mitm_defense.py     # TC-14..TC-15, TC-18, TC-22..TC-23: ECDSA, demo_keys & Replay
├── data/
│   └── demo_keys/               # Khóa định danh thử nghiệm mẫu ("CHỈ DÙNG ĐỂ DEMO")
└── evidence/
    ├── logs/                    # Log minh chứng toán học, ECDH, MITM, ECDSA defense
    ├── figures/                 # Đồ thị tập điểm đường cong Elliptic (.png)
    ├── benchmark/               # File CSV, báo cáo kèm cấu hình máy và 2 biểu đồ (.png)
    └── test_results/            # Báo cáo kết quả chạy 24 ca kiểm thử pytest

5. YÊU CẦU MÔI TRƯỜNG
---------------------
- Hệ điều hành: Windows 10/11, Linux hoặc macOS.
- Python: phiên bản 3.10 trở lên (đã kiểm chứng trên Windows 11, Python 3.13.2).

6. CÀI ĐẶT PYTHON VÀ THƯ VIỆN
-----------------------------
Di chuyển vào thư mục dự án `DeTai10_ECC_ECDH_RSA` và cài đặt thư viện:

    pip install -r requirements.txt

Danh sách thư viện chính (phiên bản đã kiểm chứng thực tế):
- cryptography >= 42.0.0 (kiểm chứng trên 51.0.0)
- matplotlib   >= 3.8.0  (kiểm chứng trên 3.11.2)
- pytest       >= 8.0.0  (kiểm chứng trên 9.2.0)

7. CÁCH CHẠY CHƯƠNG TRÌNH
------------------------
Chạy giao diện đồ họa (mở cửa sổ mới, hiển thị kết quả & vẽ đồ thị trực tiếp):

    python main.py

Chạy giao diện menu dòng lệnh tiếng Việt trên terminal (hỗ trợ cả CMD cp1252):

    python main.py --cli

Chạy tự động toàn bộ demo + xuất minh chứng + chạy 24 test case trong một lệnh:

    python main.py --run-all

8. CÁCH CHẠY TỪNG CHỨC NĂNG & ĐỔI THAM SỐ KHI VẤN ĐÁP
-----------------------------------------------------
- Trên cửa sổ GUI (`python main.py`):
  + Bấm các nút từ 1 đến 9 ở cột trái để chạy từng chức năng tương ứng.
  + Tại khung "Tham số thử nghiệm (Demo / Vấn đáp)", có thể đổi nhanh tham số
    đường cong (p, a, b) bằng nút Mẫu 1 (p=17, a=2, b=2), Mẫu 2 (p=23, a=1, b=1)
    hoặc nhập số nguyên tố p <= 997 bất kỳ và đổi nội dung thông điệp thử nghiệm.
- Chạy độc lập từng module từ thư mục gốc dự án:
    python -m src.ecc_field
    python -m src.visualization
    python -m src.ecdh
    python -m src.ecdh_lib
    python -m src.benchmark
    python -m src.mitm_attack
    python -m src.mitm_defense

9. CÁCH CHẠY KIỂM THỬ
---------------------
Chạy toàn bộ 24 ca kiểm thử tự động từ thư mục gốc dự án:

    python -m pytest -v

Hoặc chọn chức năng số 8 trên GUI / CLI. Báo cáo được lưu tự động tại:
    evidence/test_results/pytest_report.txt

10. CÁC TỆP ĐẦU VÀO, ĐẦU RA VÀ CÁCH TÁI TẠO KẾT QUẢ
---------------------------------------------------
- Đầu vào dữ liệu mẫu:
  + `data/demo_keys/alice_demo_identity_priv.pem`, `alice_demo_identity_pub.pem`
  + `data/demo_keys/bob_demo_identity_priv.pem`, `bob_demo_identity_pub.pem`
  + `data/demo_keys/demo_fingerprints.txt` (bảng đối chiếu fingerprint SHA-256)
- Đầu ra minh chứng (tái tạo toàn bộ bằng lệnh `python main.py --run-all`):
  + `evidence/logs/ecc_points_and_math_demo.txt`
  + `evidence/figures/ecc_points_p17.png`
  + `evidence/logs/ecdh_manual_demo.txt`
  + `evidence/logs/ecdh_library_demo.txt`
  + `evidence/benchmark/benchmark_results.csv`
  + `evidence/benchmark/benchmark_report.txt`
  + `evidence/benchmark/benchmark_time_comparison.png`
  + `evidence/benchmark/benchmark_size_comparison.png`
  + `evidence/logs/mitm_attack_log.txt`
  + `evidence/logs/mitm_defense_log.txt`
  + `evidence/test_results/pytest_report.txt`

11. GIẢI THÍCH KẾT QUẢ THỰC NGHIỆM
----------------------------------
- Toán học ECC: Đường cong y^2 ≡ x^3 + 2x + 2 (mod 17) có biệt thức không suy
  biến (4a^3 + 27b^2 ≡ 4 mod 17 != 0), tổng cộng 19 điểm (18 điểm hữu hạn + O),
  thỏa mãn định lý Hasse (9.75 <= 19 <= 26.25). Điểm sinh G = (5, 1) có cấp 19.
- ECDH tự cài đặt vs thư viện: Đều dẫn xuất khóa qua HKDF-SHA256 kèm salt 16B
  truyền tường minh trong gói tin và mã hóa xác thực AES-256-GCM với nonce 12B
  sinh mới mỗi lần. Phiên bản A chỉ minh họa toán học; Phiên bản B dùng P-256.
- Benchmark (đo trên Windows 11 AMD64, CPU 13th Gen Intel Core i5-13500HX 20
  luồng, RAM 15.7 GB, Python 3.13.2, cryptography 51.0.0, bản tin 1024 bytes):
  + Sinh khóa (Keygen): ECC P-256 đạt trung bình 0.0123 ms (50 vòng) so với
    RSA-3072 là 117.1738 ms (25 vòng) => ECC nhanh hơn khoảng 9,563.6 lần.
  + Ký số (Sign): ECC P-256 đạt 0.0200 ms so với RSA-3072 là 1.5178 ms (30 vòng)
    => ECC nhanh hơn khoảng 75.9 lần.
  + Xác minh (Verify): RSA-3072 đạt 0.0399 ms so với ECC P-256 là 0.0536 ms
    => RSA xác minh nhanh hơn khoảng 1.34 lần nhờ số mũ công khai nhỏ e = 65537.
  + Kích thước dữ liệu: Khóa công khai DER (91 B vs 422 B -> gọn hơn 4.64x),
    khóa riêng PKCS#8 DER (138 B vs 1795 B -> gọn hơn 13.01x), chữ ký số
    (71 B [ASN.1 DER 70-72B; raw 64B] vs 384 B -> gọn hơn 5.41x).
  + Lưu ý: Khi chạy lại benchmark trên máy khác hoặc tải CPU khác, thời gian đo
    sẽ thay đổi theo phần cứng thực tế.
- MITM & Phòng chống bằng ECDSA:
  + Không xác thực: Mallory tráo khóa tạo 2 khóa phiên riêng, đọc và sửa bản rõ.
  + Có xác thực ECDSA: Nạp khóa định danh mẫu từ `data/demo_keys/`, đối chiếu
    fingerprint SHA-256, ký payload gắn ngữ cảnh có tiền tố độ dài 4-byte và lưu
    bộ nhớ phiên chống phát lại (Replay Attack) => Chặn đứng cả giả mạo khóa lẫn
    phát lại gói tin khóa cũ.

12. CÁC GIỚI HẠN CỦA CHƯƠNG TRÌNH
---------------------------------
- Phép toán ECC tự cài đặt trong `src/ecc_field.py` dùng trường hữu hạn nhỏ để
  phục vụ giảng dạy, không chống tấn công kênh kề (side-channel) và tuyệt đối
  không dùng cho bảo mật thực tế.
- Mô phỏng MITM chỉ thực hiện cục bộ trong bộ nhớ của tiến trình Python.
- Chữ ký số ECDSA bảo vệ chống MITM dựa trên giả định khóa công khai xác minh
  của đối phương đã được phân phối tin cậy từ trước; kẻ tấn công kiểm soát hoàn
  toàn đường truyền vật lý vẫn có thể hủy gói tin gây từ chối dịch vụ (DoS).



