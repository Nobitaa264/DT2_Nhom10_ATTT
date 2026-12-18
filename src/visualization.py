"""
Module trực quan hóa đồ thị điểm đường cong Elliptic và biểu đồ benchmark.
Tác giả: Trương Gia Thịnh - 3120224138 (Thành viên 1 – Đồ thị ECC) & [Nguyễn Phạm Tiến Dũng - 3120224032] (Thành viên 5 – Biểu đồ Benchmark).

Sử dụng API hướng đối tượng thuần túy `matplotlib.figure.Figure` (không qua state-machine
toàn cục `matplotlib.pyplot`) để đảm bảo an toàn đa luồng tuyệt đối (thread-safe) khi
chạy song song với giao diện Tkinter GUI.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from matplotlib.backends.backend_agg import FigureCanvasAgg
from matplotlib.figure import Figure

from config.settings import (
    BENCHMARK_DIR,
    DEMO_CURVE_PARAMS,
    FIGURES_DIR,
    configure_utf8_console,
    ensure_directories,
)
from src.ecc_field import EllipticCurve, Point, find_sample_generator


def _save_figure_png(fig: Figure, save_path: Path, dpi: int = 150) -> None:
    """Gắn Agg canvas tạm thời và xuất file PNG an toàn trên mọi luồng."""
    FigureCanvasAgg(fig)
    fig.savefig(save_path, dpi=dpi)


def build_curve_figure(
    curve: EllipticCurve,
    highlight_points: Optional[Dict[str, Point]] = None,
) -> Figure:
    """Tạo đối tượng Figure của đồ thị tập điểm đường cong Elliptic E(F_p)."""
    all_points = [pt for pt in curve.list_points() if not pt.is_infinity]
    xs = [pt.x for pt in all_points]
    ys = [pt.y for pt in all_points]

    fig = Figure(figsize=(7.4, 5.9))
    ax = fig.add_subplot(111)
    ax.scatter(xs, ys, color="#1f77b4", s=65, label="Điểm thuộc E(F_p)", zorder=3)

    # Đường đối xứng y = p / 2 minh họa tính chất đối xứng P và -P
    ax.axhline(
        y=curve.p / 2.0,
        color="#d62728",
        linestyle="--",
        linewidth=1.2,
        alpha=0.7,
        label=f"Trục đối xứng y = {curve.p}/2",
    )

    # Đánh dấu các điểm đặc biệt nếu có (ví dụ G, 2G, 3G)
    if highlight_points:
        colors = ["#2ca02c", "#ff7f0e", "#9467bd", "#8c564b"]
        for idx, (label, pt) in enumerate(highlight_points.items()):
            if not pt.is_infinity and pt.x is not None and pt.y is not None:
                c = colors[idx % len(colors)]
                ax.scatter([pt.x], [pt.y], color=c, s=130, edgecolors="black", zorder=5)
                ax.annotate(
                    f"{label} {pt}",
                    (pt.x, pt.y),
                    textcoords="offset points",
                    xytext=(6, 6),
                    fontsize=9,
                    fontweight="bold",
                    color=c,
                )

    ax.set_title(
        f"Đồ thị tập điểm đường cong {curve}\n"
        f"(Tổng cộng {len(all_points)} điểm hữu hạn + 1 điểm vô cực O)"
    )
    ax.set_xlabel("x (mod p)")
    ax.set_ylabel("y (mod p)")
    ax.set_xlim(-0.8, curve.p - 0.2)
    ax.set_ylim(-0.8, curve.p - 0.2)

    # Tự động giãn khoảng chia trục nếu p lớn để không bị chồng nhãn số
    step = 1 if curve.p <= 31 else max(2, curve.p // 15)
    ticks = list(range(0, curve.p, step))
    ax.set_xticks(ticks)
    ax.set_yticks(ticks)
    ax.grid(True, linestyle=":", alpha=0.5)
    ax.legend(loc="upper right")
    fig.tight_layout()
    return fig


def plot_curve_points(
    curve: EllipticCurve,
    save_path: Optional[Path] = None,
    highlight_points: Optional[Dict[str, Point]] = None,
) -> Path:
    """
    Vẽ đồ thị tập các điểm hữu hạn trên đường cong Elliptic E(F_p).
    Lưu ảnh PNG và trả về đường dẫn file đã lưu.
    """
    ensure_directories()
    if save_path is None:
        save_path = FIGURES_DIR / f"ecc_points_p{curve.p}.png"

    fig = build_curve_figure(curve, highlight_points=highlight_points)
    _save_figure_png(fig, save_path, dpi=150)
    return save_path


def _format_ms_label(val_ms: float) -> str:
    """Định dạng nhãn thời gian phù hợp cho cả giá trị rất nhỏ (< 1 ms) và lớn."""
    if val_ms < 0.1:
        return f"{val_ms:.4f} ms"
    if val_ms < 1.0:
        return f"{val_ms:.3f} ms"
    return f"{val_ms:.2f} ms"


def build_benchmark_figures(summary_rows: List[Dict[str, Any]]) -> Dict[str, Figure]:
    """Tạo 2 đối tượng Figure so sánh thời gian và kích thước giữa ECC P-256 và RSA-3072."""
    operations = ["Keygen", "Sign", "Verify"]
    ecc_times: List[float] = []
    rsa_times: List[float] = []

    ecc_sizes: List[int] = []
    rsa_sizes: List[int] = []

    row_map = {(r["algorithm"], r["metric"]): r for r in summary_rows}
    for op in operations:
        ecc_times.append(float(row_map[("ECC_P256", op)]["mean_ms"]))
        rsa_times.append(float(row_map[("RSA_3072", op)]["mean_ms"]))

    size_metrics = ["PublicKey_DER", "PrivateKey_DER", "Signature"]
    for sm in size_metrics:
        ecc_sizes.append(int(row_map[("ECC_P256", sm)]["size_bytes"]))
        rsa_sizes.append(int(row_map[("RSA_3072", sm)]["size_bytes"]))

    x_pos = list(range(len(operations)))
    width = 0.35

    fig = Figure(figsize=(7.6, 5.0))
    ax = fig.add_subplot(111)
    bars1 = ax.bar([x - width / 2 for x in x_pos], ecc_times, width, label="ECC P-256 (ECDSA)", color="#2ca02c")
    bars2 = ax.bar([x + width / 2 for x in x_pos], rsa_times, width, label="RSA-3072 (RSA-PSS)", color="#1f77b4")

    ax.set_yscale("log")
    all_times = [t for t in ecc_times + rsa_times if t > 0]
    if all_times:
        ax.set_ylim(bottom=min(all_times) * 0.45, top=max(all_times) * 3.2)

    ax.set_ylabel("Thời gian trung bình (ms) - Thang Log")
    ax.set_title("So sánh thời gian thực thi: ECC P-256 vs RSA-3072 (~128-bit security)")
    ax.set_xticks(x_pos)
    ax.set_xticklabels(["Sinh khóa (Keygen)", "Ký số (Sign)", "Xác minh (Verify)"])
    ax.legend(loc="upper right")
    ax.grid(True, axis="y", linestyle=":", alpha=0.6)

    for bar in list(bars1) + list(bars2):
        h = float(bar.get_height())
        ax.annotate(
            _format_ms_label(h),
            xy=(bar.get_x() + bar.get_width() / 2, h),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
        )
    fig.tight_layout()

    x_pos2 = list(range(len(size_metrics)))
    fig2 = Figure(figsize=(7.6, 5.0))
    ax2 = fig2.add_subplot(111)
    bars3 = ax2.bar([x - width / 2 for x in x_pos2], ecc_sizes, width, label="ECC P-256", color="#2ca02c")
    bars4 = ax2.bar([x + width / 2 for x in x_pos2], rsa_sizes, width, label="RSA-3072", color="#ff7f0e")

    max_sz = max(ecc_sizes + rsa_sizes) if (ecc_sizes or rsa_sizes) else 100
    ax2.set_ylim(0, max_sz * 1.16)
    ax2.set_ylabel("Kích thước (bytes)")
    ax2.set_title("So sánh kích thước khóa và chữ ký: ECC P-256 vs RSA-3072")
    ax2.set_xticks(x_pos2)
    ax2.set_xticklabels(["Khóa công khai (DER)", "Khóa riêng (PKCS#8 DER)", "Chữ ký số (DER / Raw Bytes)"])
    ax2.legend(loc="upper right")
    ax2.grid(True, axis="y", linestyle=":", alpha=0.6)

    for bar in list(bars3) + list(bars4):
        h = float(bar.get_height())
        ax2.annotate(
            f"{int(h)} B",
            xy=(bar.get_x() + bar.get_width() / 2, h),
            xytext=(0, 4),
            textcoords="offset points",
            ha="center",
            va="bottom",
            fontsize=8.5,
            fontweight="bold",
        )
    fig2.tight_layout()

    return {"time_fig": fig, "size_fig": fig2}


def plot_benchmark_charts(
    summary_rows: List[Dict[str, Any]],
    output_dir: Optional[Path] = None,
) -> Dict[str, Path]:
    """
    Vẽ 2 biểu đồ so sánh giữa ECC P-256 và RSA-3072:
    1. Thời gian thực thi trung bình (Keygen, Sign, Verify) tính bằng ms.
    2. Kích thước khóa công khai, khóa riêng và chữ ký (bytes).
    """
    ensure_directories()
    if output_dir is None:
        output_dir = BENCHMARK_DIR

    figs = build_benchmark_figures(summary_rows)
    time_path = output_dir / "benchmark_time_comparison.png"
    size_path = output_dir / "benchmark_size_comparison.png"

    _save_figure_png(figs["time_fig"], time_path, dpi=150)
    _save_figure_png(figs["size_fig"], size_path, dpi=150)

    return {"time_chart": time_path, "size_chart": size_path}


def run_demo(
    p: Optional[int] = None,
    a: Optional[int] = None,
    b: Optional[int] = None,
    generator_coords: Optional[Tuple[int, int]] = None,
) -> Path:
    """Vẽ đồ thị đường cong Elliptic với các điểm minh họa G, 2G, 3G."""
    configure_utf8_console()
    use_default = p is None and a is None and b is None
    curve = EllipticCurve(
        p=DEMO_CURVE_PARAMS["p"] if p is None else p,
        a=DEMO_CURVE_PARAMS["a"] if a is None else a,
        b=DEMO_CURVE_PARAMS["b"] if b is None else b,
    )
    if generator_coords is not None:
        g = Point(*generator_coords)
        if not curve.is_on_curve(g) or g.is_infinity:
            g = find_sample_generator(curve)
    elif use_default:
        g = Point(*DEMO_CURVE_PARAMS["generator"])
    else:
        g = find_sample_generator(curve)

    g2 = curve.scalar_mul(2, g)
    g3 = curve.scalar_mul(3, g)
    highlights = {"G": g, "2G": g2, "3G": g3}

    saved = plot_curve_points(curve, highlight_points=highlights)
    print(f"[Thành công] Đã vẽ đồ thị đường cong {curve} và lưu tại:\n  {saved}")
    return saved


if __name__ == "__main__":
    run_demo()
