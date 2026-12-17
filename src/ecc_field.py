"""
Module cài đặt toán học đường cong Elliptic trên trường hữu hạn nguyên tố F_p.
Tác giả: Trương Gia Thịnh - 3120224138 (Thành viên 1 – Toán học ECC).

Phương trình Weierstrass rút gọn:
    y^2 ≡ x^3 + a*x + b (mod p), với p > 3 là số nguyên tố.

LƯU Ý HỌC THUẬT:
    Module này được thiết kế để minh họa bản chất toán học trên trường hữu hạn nhỏ,
    KHÔNG dùng cho mục đích bảo mật thực tế.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import List, Optional, Tuple

from config.settings import (
    DEMO_CURVE_PARAMS,
    LOGS_DIR,
    configure_utf8_console,
    ensure_directories,
)


def is_strict_int(value: object) -> bool:
    """Kiểm tra giá trị là kiểu int thực sự (loại trừ bool vì bool kế thừa int trong Python)."""
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class Point:
    """
    Biểu diễn một điểm trên đường cong Elliptic (bao gồm điểm vô cực O).
    Điểm vô cực O được biểu diễn duy nhất bởi Point(None, None).
    """

    x: Optional[int] = None
    y: Optional[int] = None

    def __post_init__(self) -> None:
        if self.x is None and self.y is None:
            return
        if self.x is None or self.y is None:
            raise ValueError(
                "Điểm không hợp lệ: tọa độ x và y phải cùng là số nguyên hoặc cùng là None (điểm vô cực O)."
            )
        if not is_strict_int(self.x) or not is_strict_int(self.y):
            raise TypeError("Tọa độ điểm (x, y) phải là số nguyên (int).")

    @property
    def is_infinity(self) -> bool:
        """Trả về True nếu đây là điểm vô cực O."""
        return self.x is None and self.y is None

    def __str__(self) -> str:
        if self.is_infinity:
            return "O (Vô cực)"
        return f"({self.x}, {self.y})"


# Hằng số đại diện cho điểm vô cực O
INFINITY = Point(None, None)


def is_prime(n: int) -> bool:
    """Kiểm tra số nguyên tố cho số nguyên dương."""
    if not is_strict_int(n) or n < 2:
        return False
    if n in (2, 3):
        return True
    if n % 2 == 0 or n % 3 == 0:
        return False
    i = 5
    while i * i <= n:
        if n % i == 0 or n % (i + 2) == 0:
            return False
        i += 6
    return True


def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """
    Thuật toán Euclid mở rộng.
    Trả về (g, x, y) sao cho a*x + b*y = g = gcd(a, b).
    """
    if not is_strict_int(a) or not is_strict_int(b):
        raise TypeError("Tham số của extended_gcd phải là số nguyên.")
    if a == 0:
        return abs(b), 0, (1 if b >= 0 else -1)
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    if old_r < 0:
        return -old_r, -old_s, -old_t
    return old_r, old_s, old_t


def mod_inverse(k: int, p: int) -> int:
    """
    Tính nghịch đảo modulo k^(-1) mod p bằng thuật toán Euclid mở rộng.
    Ném ValueError nếu k ≡ 0 (mod p) hoặc gcd(k, p) != 1.
    """
    if not is_strict_int(k) or not is_strict_int(p):
        raise TypeError("Tham số của mod_inverse phải là số nguyên.")
    if p <= 1:
        raise ValueError("Modulo p phải là số nguyên lớn hơn 1.")
    k_mod = k % p
    if k_mod == 0:
        raise ValueError("Không tồn tại nghịch đảo modulo cho 0 (chia cho 0).")
    g, x, _ = extended_gcd(k_mod, p)
    if g != 1:
        raise ValueError(
            f"Không tồn tại nghịch đảo modulo của {k} theo mod {p} vì gcd({k_mod}, {p}) = {g} != 1."
        )
    return x % p


class EllipticCurve:
    """
    Lớp biểu diễn đường cong Elliptic trên trường hữu hạn F_p:
        y^2 ≡ x^3 + a*x + b (mod p), với p > 3 là số nguyên tố.
    """

    def __init__(self, p: int, a: int, b: int) -> None:
        if not is_strict_int(p) or not is_prime(p) or p <= 3:
            raise ValueError("Tham số p phải là số nguyên tố lớn hơn 3.")
        if not is_strict_int(a) or not is_strict_int(b):
            raise TypeError("Các hệ số a và b phải là số nguyên.")

        self.p = p
        self.a = a % p
        self.b = b % p

        # Điều kiện đường cong không suy biến trên trường đặc số p > 3:
        # Biệt thức Δ = -16*(4a^3 + 27b^2) != 0 (mod p) <=> 4a^3 + 27b^2 != 0 (mod p)
        discriminant_factor = (4 * pow(self.a, 3, self.p) + 27 * pow(self.b, 2, self.p)) % self.p
        if discriminant_factor == 0:
            raise ValueError(
                f"Đường cong y^2 = x^3 + {self.a}x + {self.b} (mod {self.p}) bị suy biến "
                f"(4a^3 + 27b^2 ≡ 0 mod {self.p})."
            )
        self.discriminant = discriminant_factor

    def __str__(self) -> str:
        return f"y^2 ≡ x^3 + {self.a}x + {self.b} (mod {self.p})"

    def is_on_curve(self, point: Point) -> bool:
        """
        Kiểm tra điểm có thuộc nhóm điểm E(F_p) hay không.
        - Điểm vô cực O luôn thuộc đường cong.
        - Điểm hữu hạn (x, y) phải có tọa độ thuộc trường F_p: 0 <= x, y < p
          và thỏa mãn y^2 ≡ x^3 + a*x + b (mod p).
        """
        if not isinstance(point, Point):
            return False
        if point.is_infinity:
            return True
        x, y = point.x, point.y
        if x is None or y is None:
            return False
        if not (0 <= x < self.p and 0 <= y < self.p):
            return False
        lhs = (y * y) % self.p
        rhs = (pow(x, 3, self.p) + self.a * x + self.b) % self.p
        return lhs == rhs

    def _validate_point(self, point: Point) -> Point:
        """Xác nhận đối tượng là kiểu Point hợp lệ và thuộc đường cong E(F_p)."""
        if not isinstance(point, Point):
            raise TypeError("Đối tượng truyền vào phải là kiểu Point.")
        if point.is_infinity:
            return INFINITY
        if not self.is_on_curve(point):
            raise ValueError(
                f"Điểm {point} không thuộc đường cong {self} (tọa độ phải trong [0, {self.p - 1}] và thỏa phương trình)."
            )
        return point

    def negate(self, point: Point) -> Point:
        """Tìm phần tử đối -P = (x, -y mod p) của điểm P."""
        p_valid = self._validate_point(point)
        if p_valid.is_infinity or p_valid.x is None or p_valid.y is None:
            return INFINITY
        return Point(p_valid.x, (-p_valid.y) % self.p)

    def double(self, point: Point) -> Point:
        """
        Phép nhân đôi điểm 2P trên đường cong Elliptic.
        Nếu P = O hoặc y = 0 thì 2P = O.
        """
        p_valid = self._validate_point(point)
        if p_valid.is_infinity or p_valid.x is None or p_valid.y is None:
            return INFINITY
        x1, y1 = p_valid.x, p_valid.y

        # Nếu tiếp tuyến thẳng đứng (y1 == 0) thì 2P = O
        if y1 % self.p == 0:
            return INFINITY

        # Hệ số góc tiếp tuyến: λ = (3*x1^2 + a) * (2*y1)^(-1) mod p
        numerator = (3 * x1 * x1 + self.a) % self.p
        denominator = (2 * y1) % self.p
        lam = (numerator * mod_inverse(denominator, self.p)) % self.p

        x3 = (lam * lam - 2 * x1) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p
        return Point(x3, y3)

    def add(self, p1: Point, p2: Point) -> Point:
        """
        Phép cộng hai điểm P + Q trên đường cong Elliptic.
        Xử lý đầy đủ các trường hợp:
        - P = O hoặc Q = O
        - P = -Q => O
        - P = Q => gọi double(P)
        - P != Q => tính hệ số góc dây cung λ = (y2 - y1) * (x2 - x1)^(-1) mod p
        """
        pt1 = self._validate_point(p1)
        pt2 = self._validate_point(p2)

        if pt1.is_infinity:
            return pt2
        if pt2.is_infinity:
            return pt1

        if pt1.x is None or pt1.y is None or pt2.x is None or pt2.y is None:
            raise ValueError("Tọa độ điểm hữu hạn không hợp lệ.")
        x1, y1 = pt1.x, pt1.y
        x2, y2 = pt2.x, pt2.y

        # Nếu hai điểm có cùng hoành độ
        if x1 == x2:
            # Nếu đối nhau (y1 + y2 ≡ 0 mod p) => trả về điểm vô cực O
            if (y1 + y2) % self.p == 0:
                return INFINITY
            # Nếu trùng nhau => nhân đôi điểm
            return self.double(pt1)

        # Trường hợp tổng quát P != Q và x1 != x2
        numerator = (y2 - y1) % self.p
        denominator = (x2 - x1) % self.p
        lam = (numerator * mod_inverse(denominator, self.p)) % self.p

        x3 = (lam * lam - x1 - x2) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p
        return Point(x3, y3)

    def scalar_mul(self, k: int, point: Point) -> Point:
        """
        Phép nhân vô hướng k * P bằng thuật toán Double-and-Add.
        Hỗ trợ k = 0 (trả về O) và k < 0 (tính |k| * (-P)).
        """
        if not is_strict_int(k):
            raise TypeError("Hệ số nhân vô hướng k phải là số nguyên (int).")
        pt = self._validate_point(point)
        if k == 0 or pt.is_infinity:
            return INFINITY
        if k < 0:
            pt = self.negate(pt)
            k = -k

        result = INFINITY
        addend = pt

        while k > 0:
            if k & 1:
                result = self.add(result, addend)
            addend = self.double(addend)
            k >>= 1
        return result

    def list_points(self) -> List[Point]:
        """
        Liệt kê toàn bộ điểm trên đường cong E(F_p) (bao gồm điểm vô cực O ở cuối).
        Phù hợp với p nhỏ dùng để quan sát và giảng dạy.
        """
        points: List[Point] = []
        for x in range(self.p):
            rhs = (pow(x, 3, self.p) + self.a * x + self.b) % self.p
            for y in range(self.p):
                if (y * y) % self.p == rhs:
                    points.append(Point(x, y))
        points.append(INFINITY)
        return points

    def group_order(self) -> int:
        """Trả về cấp của nhóm E(F_p) (tổng số điểm kể cả điểm vô cực O)."""
        return len(self.list_points())

    def point_order(self, point: Point) -> int:
        """
        Xác định cấp của điểm P: số nguyên dương nhỏ nhất n sao cho n*P = O.
        """
        pt = self._validate_point(point)
        if pt.is_infinity:
            return 1
        current = pt
        order = 1
        max_possible = self.p + 1 + int(2 * math.sqrt(self.p)) + 1
        while not current.is_infinity:
            current = self.add(current, pt)
            order += 1
            if order > max_possible:
                raise RuntimeError("Vượt quá giới hạn Hasse khi tìm cấp của điểm.")
        return order

    def check_hasse_bound(self) -> Tuple[int, float, float, bool]:
        """
        Kiểm tra định lý Hasse:
            | |E(F_p)| - (p + 1) | <= 2 * sqrt(p)
        Trả về: (số điểm thực tế, cận dưới, cận trên, đạt chuẩn hay không).
        """
        n = self.group_order()
        margin = 2.0 * math.sqrt(self.p)
        lower = (self.p + 1) - margin
        upper = (self.p + 1) + margin
        return n, lower, upper, (lower <= n <= upper)

    def explain_point_addition(self, p1: Point, p2: Point) -> str:
        """Tạo chuỗi giải thích từng bước tính tay phép cộng hai điểm P + Q."""
        pt1 = self._validate_point(p1)
        pt2 = self._validate_point(p2)

        lines = [f"Đường cong: {self}", f"Tính P + Q với P = {pt1}, Q = {pt2}"]

        if pt1.is_infinity:
            lines.append("Vì P = O nên P + Q = Q = " + str(pt2))
            return "\n".join(lines)
        if pt2.is_infinity:
            lines.append("Vì Q = O nên P + Q = P = " + str(pt1))
            return "\n".join(lines)

        if pt1.x is None or pt1.y is None or pt2.x is None or pt2.y is None:
            raise ValueError("Tọa độ điểm hữu hạn không hợp lệ.")
        x1, y1 = pt1.x, pt1.y
        x2, y2 = pt2.x, pt2.y

        if x1 == x2 and y1 == y2:
            if y1 == 0:
                lines.append("Vì P = Q và y1 = 0 nên tiếp tuyến thẳng đứng => 2P = O.")
                return "\n".join(lines)
            num = (3 * x1 * x1 + self.a) % self.p
            den = (2 * y1) % self.p
            inv = mod_inverse(den, self.p)
            lam = (num * inv) % self.p
            lines.append("Trường hợp nhân đôi điểm (P = Q):")
            lines.append(f"  λ = (3*x1^2 + a) * (2*y1)^(-1) mod {self.p}")
            lines.append(f"    = (3*{x1}^2 + {self.a}) * ({den})^(-1) mod {self.p}")
            lines.append(f"    = {num} * {inv} mod {self.p} = {lam}")
        elif x1 == x2 and (y1 + y2) % self.p == 0:
            lines.append(f"Vì x1 = x2 = {x1} và y1 + y2 = {y1 + y2} ≡ 0 (mod {self.p}), Q = -P.")
            lines.append("Suy ra P + Q = O (Điểm vô cực).")
            return "\n".join(lines)
        else:
            num = (y2 - y1) % self.p
            den = (x2 - x1) % self.p
            inv = mod_inverse(den, self.p)
            lam = (num * inv) % self.p
            lines.append("Trường hợp cộng hai điểm phân biệt (P != Q):")
            lines.append(f"  λ = (y2 - y1) * (x2 - x1)^(-1) mod {self.p}")
            lines.append(f"    = ({y2} - {y1}) * ({x2} - {x1})^(-1) mod {self.p}")
            lines.append(f"    = {num} * {inv} mod {self.p} = {lam}")

        x3 = (lam * lam - x1 - x2) % self.p
        y3 = (lam * (x1 - x3) - y1) % self.p
        lines.append(f"  x3 = (λ^2 - x1 - x2) mod {self.p} = ({lam}^2 - {x1} - {x2}) mod {self.p} = {x3}")
        lines.append(f"  y3 = (λ*(x1 - x3) - y1) mod {self.p} = ({lam}*({x1} - {x3}) - {y1}) mod {self.p} = {y3}")
        lines.append(f"Kết quả: P + Q = ({x3}, {y3})")
        return "\n".join(lines)


def find_sample_generator(curve: EllipticCurve) -> Point:
    """Tìm một điểm hữu hạn có cấp lớn nhất trên đường cong nhỏ để làm điểm sinh mẫu."""
    finite_points = [pt for pt in curve.list_points() if not pt.is_infinity]
    if not finite_points:
        raise ValueError("Đường cong không có điểm hữu hạn nào.")
    best_pt = finite_points[0]
    best_ord = curve.point_order(best_pt)
    for pt in finite_points[1:]:
        ord_pt = curve.point_order(pt)
        if ord_pt > best_ord:
            best_pt = pt
            best_ord = ord_pt
    return best_pt


def run_demo(
    save_evidence: bool = True,
    p: Optional[int] = None,
    a: Optional[int] = None,
    b: Optional[int] = None,
    generator_coords: Optional[Tuple[int, int]] = None,
) -> None:
    """Chạy minh họa Công việc 1: Toán học ECC trên trường hữu hạn nhỏ."""
    configure_utf8_console()
    ensure_directories()

    use_default = p is None and a is None and b is None
    p_val = DEMO_CURVE_PARAMS["p"] if p is None else p
    a_val = DEMO_CURVE_PARAMS["a"] if a is None else a
    b_val = DEMO_CURVE_PARAMS["b"] if b is None else b

    curve = EllipticCurve(p=p_val, a=a_val, b=b_val)
    points = curve.list_points()
    order, lower, upper, valid_hasse = curve.check_hasse_bound()

    if generator_coords is not None:
        g = Point(*generator_coords)
        if not curve.is_on_curve(g) or g.is_infinity:
            g = find_sample_generator(curve)
    elif use_default:
        g = Point(*DEMO_CURVE_PARAMS["generator"])
    else:
        g = find_sample_generator(curve)

    g_order = curve.point_order(g)
    q_demo = curve.scalar_mul(2, g)
    neg_g = curve.negate(g)

    output_lines = [
        "=" * 65,
        "MINH HỌA CÔNG VIỆC 1: TOÁN HỌC ECC TRÊN TRƯỜNG HỮU HẠN NHỎ",
        "=" * 65,
        f"Đường cong: {curve}",
        f"Hệ số biệt thức 4a^3 + 27b^2 mod {p_val} = {curve.discriminant} (Khác 0 => Không suy biến)",
        f"Tổng số điểm |E(F_{p_val})| = {order} (bao gồm điểm vô cực O)",
        f"Định lý Hasse: {lower:.2f} <= {order} <= {upper:.2f} => {'HỢP LỆ' if valid_hasse else 'KHÔNG HỢP LỆ'}",
        "",
        "Danh sách toàn bộ điểm trên đường cong:",
        "  " + ", ".join(str(pt) for pt in points),
        "",
        f"Điểm sinh mẫu G = {g}, cấp của điểm ord(G) = {g_order}",
        f"Phần tử đối -G = {neg_g}, kiểm tra G + (-G) = {curve.add(g, neg_g)}",
        "",
        "--- Ví dụ tính tay phép nhân đôi (2G = G + G) ---",
        curve.explain_point_addition(g, g),
        "",
        "--- Ví dụ tính tay phép cộng hai điểm (G + 2G = 3G) ---",
        curve.explain_point_addition(g, q_demo),
        "",
        "--- Minh họa phép nhân vô hướng k*G ---",
    ]

    for k in range(1, min(7, g_order + 1)):
        output_lines.append(f"  {k:2d} * G = {curve.scalar_mul(k, g)}")
    if g_order >= 7:
        output_lines.append(f"  {g_order:2d} * G = {curve.scalar_mul(g_order, g)} (đạt điểm vô cực)")

    report_text = "\n".join(output_lines)
    print(report_text)

    if save_evidence:
        out_file = LOGS_DIR / "ecc_points_and_math_demo.txt"
        out_file.write_text(report_text, encoding="utf-8")
        print(f"\n[Minh chứng] Đã lưu danh sách điểm & ví dụ tính toán tại: {out_file}")


if __name__ == "__main__":
    run_demo()
