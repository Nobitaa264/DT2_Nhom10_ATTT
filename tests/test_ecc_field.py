"""
Kiểm thử toán học đường cong Elliptic trên trường hữu hạn nhỏ.
Tác giả: Phạm Huy Hoàng - 3120224062 (Thành viên 2 – Kiểm định và báo cáo).
"""

import pytest

from src.ecc_field import INFINITY, EllipticCurve, Point, mod_inverse


@pytest.fixture
def demo_curve() -> EllipticCurve:
    """Đường cong mẫu y^2 = x^3 + 2x + 2 (mod 17), tổng 19 điểm."""
    return EllipticCurve(p=17, a=2, b=2)


def test_tc01_point_on_curve(demo_curve: EllipticCurve) -> None:
    """
    TC-01: Kiểm tra điểm thuộc đường cong.
    Đầu vào: P = (5, 1) trên y^2 = x^3 + 2x + 2 (mod 17).
    Mong đợi: True (1^2 = 1 ≡ 125 + 10 + 2 = 137 ≡ 1 mod 17).
    """
    p = Point(5, 1)
    assert demo_curve.is_on_curve(p) is True
    assert demo_curve.is_on_curve(INFINITY) is True


def test_tc02_point_not_on_curve(demo_curve: EllipticCurve) -> None:
    """
    TC-02: Kiểm tra điểm không thuộc đường cong.
    Đầu vào: Q = (5, 2) trên y^2 = x^3 + 2x + 2 (mod 17).
    Mong đợi: False và ném ValueError khi đưa vào phép cộng.
    """
    q = Point(5, 2)
    assert demo_curve.is_on_curve(q) is False
    with pytest.raises(ValueError):
        demo_curve.add(q, Point(5, 1))


def test_tc03_add_with_infinity(demo_curve: EllipticCurve) -> None:
    """
    TC-03: Cộng điểm với điểm vô cực O.
    Đầu vào: P = (5, 1), Q = O.
    Mong đợi: P + O = P và O + P = P.
    """
    p = Point(5, 1)
    assert demo_curve.add(p, INFINITY) == p
    assert demo_curve.add(INFINITY, p) == p
    assert demo_curve.add(INFINITY, INFINITY) == INFINITY


def test_tc04_add_opposite_points(demo_curve: EllipticCurve) -> None:
    """
    TC-04: Cộng hai điểm đối nhau P + (-P).
    Đầu vào: P = (5, 1), -P = (5, 16).
    Mong đợi: Kết quả là điểm vô cực O.
    """
    p = Point(5, 1)
    neg_p = demo_curve.negate(p)
    assert neg_p == Point(5, 16)
    assert demo_curve.add(p, neg_p) == INFINITY


def test_tc05_scalar_multiplication_and_order(demo_curve: EllipticCurve) -> None:
    """
    TC-05: Phép nhân vô hướng và cấp của điểm.
    Đầu vào: G = (5, 1), cấp n = 19.
    Mong đợi: 2G = (6, 3), 3G = (10, 6), 19G = O, 0G = O, (-1)G = (5, 16).
    """
    g = Point(5, 1)
    assert demo_curve.double(g) == Point(6, 3)
    assert demo_curve.scalar_mul(2, g) == Point(6, 3)
    assert demo_curve.scalar_mul(3, g) == Point(10, 6)
    assert demo_curve.scalar_mul(19, g) == INFINITY
    assert demo_curve.scalar_mul(0, g) == INFINITY
    assert demo_curve.scalar_mul(-1, g) == Point(5, 16)
    assert demo_curve.point_order(g) == 19


def test_tc06_singular_curve_and_mod_inverse_edge_cases() -> None:
    """
    TC-06: Đường cong suy biến, p không nguyên tố và mẫu số không có nghịch đảo modulo.
    Đầu vào: y^2 = x^3 (mod 17), p = 15, mod_inverse(0, 17).
    Mong đợi: Ném ValueError.
    """
    with pytest.raises(ValueError):
        EllipticCurve(p=17, a=0, b=0)
    with pytest.raises(ValueError):
        mod_inverse(0, 17)
    with pytest.raises(ValueError):
        EllipticCurve(p=15, a=2, b=2)


def test_tc07_hasse_bound(demo_curve: EllipticCurve) -> None:
    """
    TC-07: Kiểm tra định lý Hasse cho số điểm trên E(F_p).
    Đầu vào: Đường cong p=17, a=2, b=2.
    Mong đợi: |E(F_17)| = 19 nằm trong [18 - 2*sqrt(17), 18 + 2*sqrt(17)].
    """
    order, lower, upper, is_valid = demo_curve.check_hasse_bound()
    assert order == 19
    assert is_valid is True
    assert lower <= order <= upper


def test_tc19_point_domain_and_strict_type_validation(demo_curve: EllipticCurve) -> None:
    """
    TC-19: Kiểm tra tính chặt chẽ miền tọa độ F_p và loại trừ kiểu dữ liệu sai (None lẻ, str, bool).
    Mong đợi:
    - Point(5, None) hoặc Point(None, 1) ném ValueError.
    - Point("5", 1) hoặc Point(True, 1) ném TypeError.
    - Điểm ngoài miền [0, p-1] như Point(22, 1) hoặc Point(-12, 1) có is_on_curve == False.
    - scalar_mul(True, G) ném TypeError.
    """
    with pytest.raises(ValueError):
        Point(5, None)
    with pytest.raises(ValueError):
        Point(None, 1)
    with pytest.raises(TypeError):
        Point("5", 1)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        Point(True, 1)

    # Tọa độ 22 ≡ 5 (mod 17) nhưng nằm ngoài F_17 = {0..16} => không thuộc E(F_17)
    assert demo_curve.is_on_curve(Point(22, 1)) is False
    assert demo_curve.is_on_curve(Point(-12, 1)) is False
    with pytest.raises(ValueError):
        demo_curve.add(Point(22, 1), Point(5, 1))

    with pytest.raises(TypeError):
        demo_curve.scalar_mul(True, Point(5, 1))
    with pytest.raises(TypeError):
        EllipticCurve(17, True, 2)

@pytest.mark.parametrize(
    "p, a, b, expected_order",
    [
        (5, 1, 1, 9),
        (7, 1, 1, 5),
        (17, 2, 2, 19),
        (19, 2, 3, 20),
        (23, 1, 1, 28),
    ],
)
def test_hasse_bound_multiple_curves(
    p: int,
    a: int,
    b: int,
    expected_order: int,
) -> None:
    """Kiểm tra Hasse trên nhiều đường cong Elliptic."""
    curve = EllipticCurve(p, a, b)

    order, lower, upper, is_valid = curve.check_hasse_bound()

    assert order == expected_order
    assert lower <= order <= upper
    assert is_valid is True