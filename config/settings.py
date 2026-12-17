"""
Cấu hình trung tâm cho dự án Đề tài 10: ECC - ECDH - RSA.
Tác giả: Nguyễn Đình Minh Đạt - 3120224028 (Thành viên 6 – Tích hợp hệ thống).
Chứa các tham số đường cong mẫu, cấu hình benchmark, đường dẫn lưu minh chứng
và tiện ích cấu hình UTF-8 an toàn cho Windows Console.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Thư mục gốc của dự án (DeTai10_ECC_ECDH_RSA/)
BASE_DIR: Path = Path(__file__).resolve().parent.parent

# Các thư mục dữ liệu và minh chứng
DATA_DIR: Path = BASE_DIR / "data"
DEMO_KEYS_DIR: Path = DATA_DIR / "demo_keys"

EVIDENCE_DIR: Path = BASE_DIR / "evidence"
LOGS_DIR: Path = EVIDENCE_DIR / "logs"
FIGURES_DIR: Path = EVIDENCE_DIR / "figures"
BENCHMARK_DIR: Path = EVIDENCE_DIR / "benchmark"
TEST_RESULTS_DIR: Path = EVIDENCE_DIR / "test_results"

# Tham số đường cong Elliptic nhỏ mặc định cho minh họa toán học (Công việc 1 & 2A)
# Đường cong: y^2 ≡ x^3 + 2x + 2 (mod 17)
#   4*(2^3) + 27*(2^2) = 32 + 108 = 140 ≡ 4 (mod 17) != 0 (không suy biến)
#   Tổng số điểm |E(F_17)| = 19 (số nguyên tố => mọi điểm != O đều là điểm sinh)
DEMO_CURVE_PARAMS = {
    "p": 17,
    "a": 2,
    "b": 2,
    "generator": (5, 1),
}

# Đường cong nhỏ thứ hai phục vụ đổi tham số nhanh khi demo & vấn đáp
# Đường cong: y^2 ≡ x^3 + x + 1 (mod 23), |E(F_23)| = 28, điểm G = (0, 1) có cấp 28
ALT_CURVE_PARAMS = {
    "p": 23,
    "a": 1,
    "b": 1,
    "generator": (0, 1),
}

# Tham số cho ECDH & Benchmark chuẩn thực tế (Công việc 2B & 3)
ECC_STANDARD_CURVE_NAME = "SECP256R1 (NIST P-256)"
RSA_KEY_SIZE_BITS = 3072
AES_KEY_SIZE_BYTES = 32  # AES-256 (256-bit)
AES_GCM_NONCE_BYTES = 12  # 96-bit nonce chuẩn NIST SP 800-38D cho AES-GCM

# Cấu hình Benchmark (Công việc 3)
BENCHMARK_WARMUP_ROUNDS = 3
BENCHMARK_ECC_ROUNDS = 50
BENCHMARK_RSA_KEYGEN_ROUNDS = 25  # Đủ mẫu thống kê ổn định cho sinh khóa RSA-3072
BENCHMARK_RSA_SIGN_VERIFY_ROUNDS = 30
BENCHMARK_MESSAGE_SIZE_BYTES = 1024  # 1 KB thông điệp thử nghiệm


def configure_utf8_console() -> None:
    """
    Đảm bảo stdout/stderr hỗ trợ in tiếng Việt và ký hiệu toán học Unicode
    trên Windows CMD/PowerShell mặc định (tránh lỗi UnicodeEncodeError với cp1252).
    """
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                enc = getattr(stream, "encoding", None) or ""
                if enc.lower().replace("-", "") != "utf8":
                    stream.reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError, AttributeError):
                pass


def ensure_directories() -> None:
    """Đảm bảo toàn bộ thư mục dữ liệu và minh chứng đều tồn tại."""
    for directory in (
        DATA_DIR,
        DEMO_KEYS_DIR,
        EVIDENCE_DIR,
        LOGS_DIR,
        FIGURES_DIR,
        BENCHMARK_DIR,
        TEST_RESULTS_DIR,
    ):
        directory.mkdir(parents=True, exist_ok=True)
