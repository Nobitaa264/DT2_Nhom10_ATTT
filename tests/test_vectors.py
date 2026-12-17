"""
Kiểm thử đối chiếu với test vector độc lập, RFC 5869 (HKDF-SHA256), đường cong phụ và trực quan hóa.
Tác giả: Phạm Huy Hoàng - 3120224062 (Thành viên 2 – Kiểm định và báo cáo).
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from config.settings import ALT_CURVE_PARAMS
from src.benchmark import run_benchmark
from src.ecc_field import INFINITY, EllipticCurve, Point
from src.visualization import build_benchmark_figures, build_curve_figure


def test_tc08_known_ecc_small_curve_vectors() -> None:
    """
    TC-08: Đối chiếu kết quả nhân vô hướng với bảng vector chuẩn của đường cong y^2 = x^3 + 2x + 2 (mod 17), G = (5, 1).
    (Nguồn tham chiếu: Paar & Pelzl, Understanding Cryptography, Ch. 9).
    """
    curve = EllipticCurve(p=17, a=2, b=2)
    g = Point(5, 1)
    expected_vectors = {
        1: Point(5, 1),
        2: Point(6, 3),
        3: Point(10, 6),
        4: Point(3, 1),
        5: Point(9, 16),
        6: Point(16, 13),
        7: Point(0, 6),
        8: Point(13, 7),
        9: Point(7, 6),
        10: Point(7, 11),
        18: Point(5, 16),
        19: INFINITY,
    }
    for k, expected_pt in expected_vectors.items():
        assert curve.scalar_mul(k, g) == expected_pt


def test_tc09_rfc5869_hkdf_sha256_test_vector() -> None:
    """
    TC-09: Kiểm chứng HKDF-SHA256 khớp với Test Case 1 trong RFC 5869 (Appendix A.1).
    Đầu vào: IKM = 0x0b * 22, salt = 0x00..0x0c, info = 0xf0..0xf9, L = 42.
    """
    ikm = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    expected_okm = bytes.fromhex(
        "3cb25f25faacd57a90434f64d0362f2a"
        "2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
        "34007208d5b887185865"
    )
    okm = HKDF(
        algorithm=hashes.SHA256(),
        length=42,
        salt=salt,
        info=info,
    ).derive(ikm)
    assert okm == expected_okm


def test_tc24_alt_curve_and_benchmark_visualization_smoke() -> None:
    """
    TC-24: Kiểm chứng đường cong phụ ALT_CURVE_PARAMS (p=23, a=1, b=1) cùng quy trình
    chạy benchmark rút gọn & dựng Figure hướng đối tượng.
    """
    alt_curve = EllipticCurve(
        p=ALT_CURVE_PARAMS["p"],
        a=ALT_CURVE_PARAMS["a"],
        b=ALT_CURVE_PARAMS["b"],
    )
    order, _low, _high, valid_hasse = alt_curve.check_hasse_bound()
    assert order == 28
    assert valid_hasse is True

    g_alt = Point(*ALT_CURVE_PARAMS["generator"])
    assert alt_curve.is_on_curve(g_alt) is True
    assert alt_curve.point_order(g_alt) == 28

    fig_curve = build_curve_figure(alt_curve, highlight_points={"G": g_alt})
    assert len(fig_curve.axes) == 1

    rows = run_benchmark(
        save_evidence=False,
        ecc_rounds=3,
        rsa_keygen_rounds=1,
        rsa_sign_verify_rounds=2,
    )
    assert len(rows) == 12
    bench_figs = build_benchmark_figures(rows)
    assert "time_fig" in bench_figs and "size_fig" in bench_figs
