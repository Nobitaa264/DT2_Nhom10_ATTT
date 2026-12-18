"""
Module đo đạc và so sánh hiệu năng thực tế giữa ECC (SECP256R1/P-256) và RSA (RSA-3072).
Tác giả: [Nguyễn Phạm Tiến Dũng-3120224032] (Thành viên 5 – Benchmark).

Tiêu chí đo:
1. Thời gian sinh khóa (Keygen).
2. Thời gian ký số (ECDSA + SHA-256 vs RSA-PSS + SHA-256).
3. Thời gian xác minh chữ ký (Verify).
4. Kích thước khóa công khai (DER bytes).
5. Kích thước khóa riêng (PKCS#8 DER bytes).
6. Kích thước chữ ký (ASN.1 DER bytes cho ECDSA; raw bytes cho RSA-PSS).

Ghi chú học thuật:
    ECC P-256 và RSA-3072 có mức an toàn ước tính tương đương (~128 bit theo NIST SP 800-57).
    Mọi số liệu đều được đo trực tiếp trên máy chạy chương trình bằng `time.perf_counter()`.
"""

from __future__ import annotations

import csv
import ctypes
import os
import platform
import statistics
import time
from typing import Any, Callable, Dict, List

import cryptography
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from config.settings import (
    BENCHMARK_DIR,
    BENCHMARK_ECC_ROUNDS,
    BENCHMARK_MESSAGE_SIZE_BYTES,
    BENCHMARK_RSA_KEYGEN_ROUNDS,
    BENCHMARK_RSA_SIGN_VERIFY_ROUNDS,
    BENCHMARK_WARMUP_ROUNDS,
    ECC_STANDARD_CURVE_NAME,
    RSA_KEY_SIZE_BITS,
    configure_utf8_console,
    ensure_directories,
)
from src.visualization import plot_benchmark_charts


def _get_cpu_name() -> str:
    """Lấy tên CPU chi tiết (ưu tiên Registry trên Windows, fallback sang platform.processor)."""
    if platform.system() == "Windows":
        try:
            import winreg  # type: ignore[import-not-found]

            key_path = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path) as key:
                cpu_name, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                if isinstance(cpu_name, str) and cpu_name.strip():
                    return cpu_name.strip()
        except OSError:
            pass
    proc = platform.processor()
    return proc.strip() if proc else platform.machine()


def _get_total_ram_gb() -> str:
    """Lấy tổng dung lượng RAM (GB) bằng thư viện chuẩn nếu hệ điều hành hỗ trợ."""
    if platform.system() == "Windows":
        try:
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
                return f"{stat.ullTotalPhys / (1024 ** 3):.1f} GB"
        except Exception:
            pass
    return "Không xác định"


def get_machine_specs() -> str:
    """Trả về chuỗi mô tả đầy đủ cấu hình phần cứng và phần mềm máy thử nghiệm."""
    cpu_name = _get_cpu_name()
    cpu_cores = os.cpu_count() or "N/A"
    ram_gb = _get_total_ram_gb()
    return (
        f"Hệ điều hành: {platform.system()} {platform.release()} ({platform.machine()})\n"
        f"CPU         : {cpu_name} ({cpu_cores} luồng)\n"
        f"RAM         : {ram_gb}\n"
        f"Python      : {platform.python_version()}\n"
        f"cryptography: {cryptography.__version__}\n"
        f"Đường cong  : {ECC_STANDARD_CURVE_NAME} vs RSA-{RSA_KEY_SIZE_BITS}\n"
        f"Bản tin thử : {BENCHMARK_MESSAGE_SIZE_BYTES} bytes"
    )


def _measure_operation(func: Callable[[], Any], rounds: int, warmup: int) -> Dict[str, float]:
    """Chạy warm-up và đo thời gian thực thi (ms) qua nhiều vòng lặp."""
    if rounds < 1:
        raise ValueError("Số vòng lặp benchmark (rounds) phải >= 1.")
    for _ in range(max(0, warmup)):
        func()

    samples_ms: List[float] = []
    for _ in range(rounds):
        start = time.perf_counter()
        func()
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        samples_ms.append(elapsed_ms)

    return {
        "rounds": rounds,
        "mean_ms": statistics.mean(samples_ms),
        "median_ms": statistics.median(samples_ms),
        "stdev_ms": statistics.stdev(samples_ms) if len(samples_ms) > 1 else 0.0,
        "min_ms": min(samples_ms),
        "max_ms": max(samples_ms),
    }


def run_benchmark(
    save_evidence: bool = True,
    ecc_rounds: int = BENCHMARK_ECC_ROUNDS,
    rsa_keygen_rounds: int = BENCHMARK_RSA_KEYGEN_ROUNDS,
    rsa_sign_verify_rounds: int = BENCHMARK_RSA_SIGN_VERIFY_ROUNDS,
) -> List[Dict[str, Any]]:
    """
    Thực hiện benchmark toàn diện ECC P-256 vs RSA-3072.
    Trả về danh sách các dòng thống kê và lưu CSV + biểu đồ nếu `save_evidence=True`.
    """
    configure_utf8_console()
    ensure_directories()
    message = os.urandom(BENCHMARK_MESSAGE_SIZE_BYTES)

    # 1. Đo ECC P-256 (ECDSA + SHA-256)
    ecc_keygen_stats = _measure_operation(
        lambda: ec.generate_private_key(ec.SECP256R1()),
        rounds=ecc_rounds,
        warmup=BENCHMARK_WARMUP_ROUNDS,
    )
    ecc_priv = ec.generate_private_key(ec.SECP256R1())
    ecc_pub = ecc_priv.public_key()

    ecc_sign_stats = _measure_operation(
        lambda: ecc_priv.sign(message, ec.ECDSA(hashes.SHA256())),
        rounds=ecc_rounds,
        warmup=BENCHMARK_WARMUP_ROUNDS,
    )
    ecc_sig = ecc_priv.sign(message, ec.ECDSA(hashes.SHA256()))

    ecc_verify_stats = _measure_operation(
        lambda: ecc_pub.verify(ecc_sig, message, ec.ECDSA(hashes.SHA256())),
        rounds=ecc_rounds,
        warmup=BENCHMARK_WARMUP_ROUNDS,
    )

    ecc_pub_der = ecc_pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    ecc_priv_der = ecc_priv.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    # Thu thập phân phối độ dài chữ ký ECDSA DER trên nhiều mẫu (do ASN.1 DER biến thiên 70-72 bytes)
    ecc_sig_lengths = [
        len(ecc_priv.sign(message, ec.ECDSA(hashes.SHA256())))
        for _ in range(max(10, ecc_rounds))
    ]
    ecc_sig_typical_len = int(round(statistics.median(ecc_sig_lengths)))
    ecc_sig_min_len = min(ecc_sig_lengths)
    ecc_sig_max_len = max(ecc_sig_lengths)

    # 2. Đo RSA-3072 (RSA-PSS + SHA-256)
    rsa_keygen_stats = _measure_operation(
        lambda: rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE_BITS),
        rounds=rsa_keygen_rounds,
        warmup=BENCHMARK_WARMUP_ROUNDS,
    )
    rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE_BITS)
    rsa_pub = rsa_priv.public_key()
    rsa_pss_padding = padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )

    rsa_sign_stats = _measure_operation(
        lambda: rsa_priv.sign(message, rsa_pss_padding, hashes.SHA256()),
        rounds=rsa_sign_verify_rounds,
        warmup=BENCHMARK_WARMUP_ROUNDS,
    )
    rsa_sig = rsa_priv.sign(message, rsa_pss_padding, hashes.SHA256())

    rsa_verify_stats = _measure_operation(
        lambda: rsa_pub.verify(rsa_sig, message, rsa_pss_padding, hashes.SHA256()),
        rounds=rsa_sign_verify_rounds,
        warmup=BENCHMARK_WARMUP_ROUNDS,
    )

    rsa_pub_der = rsa_pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    rsa_priv_der = rsa_priv.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    # Tổng hợp dữ liệu chuẩn hóa
    rows: List[Dict[str, Any]] = []
    time_items = [
        ("ECC_P256", "Keygen", ecc_keygen_stats),
        ("ECC_P256", "Sign", ecc_sign_stats),
        ("ECC_P256", "Verify", ecc_verify_stats),
        ("RSA_3072", "Keygen", rsa_keygen_stats),
        ("RSA_3072", "Sign", rsa_sign_stats),
        ("RSA_3072", "Verify", rsa_verify_stats),
    ]
    for algo, metric, st in time_items:
        rows.append(
            {
                "algorithm": algo,
                "metric": metric,
                "rounds": st["rounds"],
                "mean_ms": round(st["mean_ms"], 4),
                "median_ms": round(st["median_ms"], 4),
                "stdev_ms": round(st["stdev_ms"], 4),
                "min_ms": round(st["min_ms"], 4),
                "max_ms": round(st["max_ms"], 4),
                "size_bytes": "",
            }
        )

    size_items = [
        ("ECC_P256", "PublicKey_DER", 1, len(ecc_pub_der)),
        ("ECC_P256", "PrivateKey_DER", 1, len(ecc_priv_der)),
        ("ECC_P256", "Signature", len(ecc_sig_lengths), ecc_sig_typical_len),
        ("RSA_3072", "PublicKey_DER", 1, len(rsa_pub_der)),
        ("RSA_3072", "PrivateKey_DER", 1, len(rsa_priv_der)),
        ("RSA_3072", "Signature", 1, len(rsa_sig)),
    ]
    for algo, metric, sample_cnt, size_val in size_items:
        rows.append(
            {
                "algorithm": algo,
                "metric": metric,
                "rounds": sample_cnt,
                "mean_ms": "",
                "median_ms": "",
                "stdev_ms": "",
                "min_ms": "",
                "max_ms": "",
                "size_bytes": size_val,
            }
        )

    env_info = get_machine_specs()

    keygen_speedup = rsa_keygen_stats["mean_ms"] / ecc_keygen_stats["mean_ms"]
    sign_speedup = rsa_sign_stats["mean_ms"] / ecc_sign_stats["mean_ms"]
    ecc_vs_rsa_verify = ecc_verify_stats["mean_ms"] / rsa_verify_stats["mean_ms"]
    pub_ratio = len(rsa_pub_der) / len(ecc_pub_der)
    priv_ratio = len(rsa_priv_der) / len(ecc_priv_der)
    sig_ratio = len(rsa_sig) / ecc_sig_typical_len

    report_lines = [
        "=" * 80,
        "MINH HỌA CÔNG VIỆC 3: BENCHMARK ECC (P-256) VS RSA (3072-BIT)",
        "=" * 80,
        env_info,
        "",
        "Ghi chú: ECC P-256 (ECDSA + SHA-256) và RSA-3072 (RSA-PSS + SHA-256) cùng đạt",
        "mức an toàn ước tính ~128 bit (NIST SP 800-57). Số liệu đo trực tiếp trên máy.",
        "",
        "1. BẢNG SO SÁNH THỜI GIAN THỰC THI (ms):",
        f"{'Thuật toán':<12} | {'Tác vụ':<8} | {'Vòng':<5} | {'Trung bình':<11} | {'Trung vị':<10} | {'Độ lệch chuẩn':<13} | {'Min':<9} | {'Max':<9}",
        "-" * 92,
    ]
    for r in rows[:6]:
        report_lines.append(
            f"{r['algorithm']:<12} | {r['metric']:<8} | {r['rounds']:<5} | "
            f"{r['mean_ms']:<11.4f} | {r['median_ms']:<10.4f} | {r['stdev_ms']:<13.4f} | "
            f"{r['min_ms']:<9.4f} | {r['max_ms']:<9.4f}"
        )

    ecc_sig_note = f"{ecc_sig_typical_len} (DER {ecc_sig_min_len}-{ecc_sig_max_len}B; raw 64B)"
    report_lines.extend(
        [
            "",
            "2. BẢNG SO SÁNH KÍCH THƯỚC KHÓA VÀ CHỮ KÝ (bytes):",
            f"{'Thành phần':<22} | {'ECC P-256 (bytes)':<28} | {'RSA-3072 (bytes)':<18} | {'Gọn hơn':<10}",
            "-" * 86,
            f"{'Khóa công khai (DER)':<22} | {len(ecc_pub_der):<28} | {len(rsa_pub_der):<18} | {pub_ratio:.2f}x",
            f"{'Khóa riêng (PKCS#8)':<22} | {len(ecc_priv_der):<28} | {len(rsa_priv_der):<18} | {priv_ratio:.2f}x",
            f"{'Chữ ký số':<22} | {ecc_sig_note:<28} | {len(rsa_sig):<18} | {sig_ratio:.2f}x",
            "",
            "3. TRẢ LỜI CÂU HỎI TRỌNG TÂM ĐỀ TÀI 10 (Cùng mức an toàn ~128-bit):",
            f"  - Sinh khóa (Keygen)  : ECC P-256 nhanh hơn RSA-3072 khoảng {keygen_speedup:,.1f} lần.",
            f"  - Ký số (Sign)        : ECC P-256 nhanh hơn RSA-3072 khoảng {sign_speedup:.1f} lần.",
            f"  - Xác minh (Verify)   : RSA-3072 xác minh nhanh hơn ECC P-256 khoảng {ecc_vs_rsa_verify:.2f} lần (nhờ mũ công khai nhỏ e = 65537).",
            f"  - Độ gọn dữ liệu      : ECC P-256 có khóa công khai gọn hơn {pub_ratio:.2f}x, khóa riêng gọn hơn {priv_ratio:.2f}x, chữ ký DER gọn hơn {sig_ratio:.2f}x.",
        ]
    )

    report_text = "\n".join(report_lines)
    print(report_text)

    if save_evidence:
        csv_path = BENCHMARK_DIR / "benchmark_results.csv"
        fieldnames = ["algorithm", "metric", "rounds", "mean_ms", "median_ms", "stdev_ms", "min_ms", "max_ms", "size_bytes"]
        with csv_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

        report_path = BENCHMARK_DIR / "benchmark_report.txt"
        report_path.write_text(report_text, encoding="utf-8")

        charts = plot_benchmark_charts(rows, output_dir=BENCHMARK_DIR)
        print(f"\n[Minh chứng] Đã lưu CSV tại       : {csv_path}")
        print(f"[Minh chứng] Đã lưu báo cáo tại   : {report_path}")
        print(f"[Minh chứng] Đã lưu biểu đồ tại   : {charts['time_chart']}")
        print(f"[Minh chứng] Đã lưu biểu đồ tại   : {charts['size_chart']}")

    return rows


def run_demo() -> None:
    """Điểm chạy mặc định cho module benchmark."""
    configure_utf8_console()
    print("Đang chạy benchmark thực tế ECC P-256 vs RSA-3072 (vui lòng chờ vài giây)...")
    run_benchmark(save_evidence=True)


if __name__ == "__main__":
    run_demo()
