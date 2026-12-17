"""
Giao diện đồ họa (GUI) bằng Tkinter + Matplotlib hướng đối tượng nhúng trực tiếp.
Tác giả: Nguyễn Đình Minh Đạt - 3120224028 (Thành viên 6 – Tích hợp hệ thống).

Đặc điểm:
- Sử dụng `matplotlib.figure.Figure` hướng đối tượng thuần túy (không dùng `matplotlib.pyplot`
  toàn cục), đảm bảo an toàn luồng (thread-safe) tuyệt đối khi chạy tác vụ nền.
- Cho phép đổi nhanh tham số đường cong (p, a, b) và thông điệp thử nghiệm ngay trên giao diện
  để phục vụ demo trực tiếp và vấn đáp với giảng viên.
"""

from __future__ import annotations

import contextlib
import io
import os
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk
from typing import Callable, Dict, List, Optional, Tuple

from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg, NavigationToolbar2Tk
from matplotlib.figure import Figure

from config.settings import (
    ALT_CURVE_PARAMS,
    BASE_DIR,
    DEMO_CURVE_PARAMS,
    TEST_RESULTS_DIR,
    ensure_directories,
)
from src import benchmark, ecc_field, ecdh, ecdh_lib, mitm_attack, mitm_defense, visualization
from src.ecc_field import EllipticCurve, Point, find_sample_generator


def execute_pytest_and_save_report() -> Tuple[int, str]:
    """Chạy pytest trong tiến trình con, lưu báo cáo vào evidence/test_results/ và trả về (returncode, output)."""
    ensure_directories()
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    cmd = [sys.executable, "-m", "pytest", str(BASE_DIR / "tests"), "-v"]
    result = subprocess.run(
        cmd,
        cwd=str(BASE_DIR),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
    )
    output = (result.stdout or "") + ("\n" + result.stderr if result.stderr else "")
    report_path = TEST_RESULTS_DIR / "pytest_report.txt"
    report_path.write_text(output, encoding="utf-8")
    full_msg = f"{output}\n[Minh chứng] Đã lưu báo cáo kiểm thử tại: {report_path}\n"
    return result.returncode, full_msg


class DeTai10GUI:
    """Cửa sổ giao diện chính cho Đề tài 10: ECC - ECDH - RSA - MITM."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Đề tài 10 (Nhóm 2): Mật mã đường cong Elliptic (ECC) - ECDH - RSA - Phòng chống MITM")
        self.root.geometry("1240x800")
        self.root.minsize(1020, 680)

        self._is_running = False
        self._current_figures: List[Figure] = []
        self._canvas_widgets: List[tk.Widget] = []

        self.p_var = tk.StringVar(value=str(DEMO_CURVE_PARAMS["p"]))
        self.a_var = tk.StringVar(value=str(DEMO_CURVE_PARAMS["a"]))
        self.b_var = tk.StringVar(value=str(DEMO_CURVE_PARAMS["b"]))
        self.msg_var = tk.StringVar(value="Giao dich chuyen khoan 10.000.000 VND cho Bob.")

        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._setup_styles()
        self._build_layout()

    def _setup_styles(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Header.TLabel", font=("Segoe UI", 13, "bold"), foreground="#1b365d")
        style.configure("SubHeader.TLabel", font=("Segoe UI", 9), foreground="#4a5568")
        style.configure("Menu.TButton", font=("Segoe UI", 9, "bold"), padding=(8, 6))
        style.configure("Small.TButton", font=("Segoe UI", 8), padding=(4, 3))

    def _build_layout(self) -> None:
        ensure_directories()

        # Header
        header_frame = ttk.Frame(self.root, padding=(12, 10, 12, 6))
        header_frame.pack(fill=tk.X)
        ttk.Label(
            header_frame,
            text="ĐỀ TÀI 10 (NHÓM 2): MẬT MÃ ĐƯỜNG CONG ELLIPTIC (ECC) – ECDH – SO SÁNH RSA & PHÒNG CHỐNG MITM",
            style="Header.TLabel",
        ).pack(anchor=tk.W)
        ttk.Label(
            header_frame,
            text="Chọn chức năng bên trái để thực thi và xem kết quả / biểu đồ trực tiếp. Có thể đổi tham số đường cong để kiểm nghiệm khi vấn đáp.",
            style="SubHeader.TLabel",
        ).pack(anchor=tk.W, pady=(2, 0))

        main_pane = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        main_pane.pack(fill=tk.BOTH, expand=True, padx=10, pady=(4, 10))

        # --- CỘT TRÁI: MENU CHỨC NĂNG & THAM SỐ THỬ NGHIỆM ---
        left_outer = ttk.Frame(main_pane)
        main_pane.add(left_outer, weight=0)

        left_frame = ttk.LabelFrame(left_outer, text="Bảng điều khiển chức năng", padding=8)
        left_frame.pack(fill=tk.X)

        menu_items = [
            ("1. Phép toán ECC trên F_p", self._action_ecc_math),
            ("2. Vẽ đồ thị đường cong Elliptic", self._action_plot_curve),
            ("3. ECDH tự cài đặt (Phiên bản A)", self._action_ecdh_manual),
            ("4. ECDH bằng thư viện (Phiên bản B)", self._action_ecdh_library),
            ("5. So sánh hiệu năng ECC vs RSA", self._action_benchmark),
            ("6. Mô phỏng tấn công MITM", self._action_mitm_attack),
            ("7. Phòng chống MITM bằng ECDSA", self._action_mitm_defense),
            ("8. Chạy bộ kiểm thử (pytest)", self._action_run_tests),
            ("9. Chạy toàn bộ Demo (1 -> 8)", self._action_run_all),
        ]

        self.buttons: List[ttk.Button] = []
        for label, cmd in menu_items:
            btn = ttk.Button(left_frame, text=label, style="Menu.TButton", command=cmd, width=34)
            btn.pack(fill=tk.X, pady=3)
            self.buttons.append(btn)

        # Khung tùy chỉnh tham số nhanh phục vụ vấn đáp
        param_frame = ttk.LabelFrame(left_outer, text="Tham số thử nghiệm (Demo / Vấn đáp)", padding=8)
        param_frame.pack(fill=tk.X, pady=(8, 0))

        curve_row = ttk.Frame(param_frame)
        curve_row.pack(fill=tk.X, pady=(0, 4))
        ttk.Label(curve_row, text="p:").pack(side=tk.LEFT)
        ttk.Entry(curve_row, textvariable=self.p_var, width=6).pack(side=tk.LEFT, padx=(2, 8))
        ttk.Label(curve_row, text="a:").pack(side=tk.LEFT)
        ttk.Entry(curve_row, textvariable=self.a_var, width=5).pack(side=tk.LEFT, padx=(2, 8))
        ttk.Label(curve_row, text="b:").pack(side=tk.LEFT)
        ttk.Entry(curve_row, textvariable=self.b_var, width=5).pack(side=tk.LEFT, padx=(2, 0))

        preset_row = ttk.Frame(param_frame)
        preset_row.pack(fill=tk.X, pady=(0, 6))
        ttk.Button(
            preset_row,
            text=f"Mẫu 1 (p={DEMO_CURVE_PARAMS['p']})",
            style="Small.TButton",
            command=lambda: self._apply_curve_preset(DEMO_CURVE_PARAMS),
        ).pack(side=tk.LEFT, expand=True, fill=tk.X, padx=(0, 3))
        ttk.Button(
            preset_row,
            text=f"Mẫu 2 (p={ALT_CURVE_PARAMS['p']})",
            style="Small.TButton",
            command=lambda: self._apply_curve_preset(ALT_CURVE_PARAMS),
        ).pack(side=tk.LEFT, expand=True, fill=tk.X, padx=(3, 0))

        ttk.Label(param_frame, text="Thông điệp thử nghiệm (ECDH/MITM):").pack(anchor=tk.W)
        ttk.Entry(param_frame, textvariable=self.msg_var, width=36).pack(fill=tk.X, pady=(2, 0))

        exit_btn = ttk.Button(left_outer, text="0. Thoát chương trình", style="Menu.TButton", command=self._on_close)
        exit_btn.pack(fill=tk.X, pady=(8, 4))

        self.status_var = tk.StringVar(value="Trạng thái: Sẵn sàng")
        ttk.Label(left_outer, textvariable=self.status_var, foreground="#2b6cb0", wraplength=270).pack(
            anchor=tk.W, pady=(4, 0)
        )

        # --- CỘT PHẢI: NOTEBOOK (TAB VĂN BẢN & TAB HÌNH ẢNH) ---
        right_frame = ttk.Frame(main_pane)
        main_pane.add(right_frame, weight=1)

        self.notebook = ttk.Notebook(right_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        # Tab 1: Kết quả chi tiết (Text)
        self.text_tab = ttk.Frame(self.notebook, padding=6)
        self.notebook.add(self.text_tab, text="Kết quả & Nhật ký")

        self.output_text = scrolledtext.ScrolledText(
            self.text_tab,
            wrap=tk.WORD,
            font=("Consolas", 10),
            bg="#fdfdfd",
            fg="#1a202c",
        )
        self.output_text.pack(fill=tk.BOTH, expand=True)
        self._set_text(
            "Chào mừng bạn đến với chương trình mô phỏng Đề tài 10 (Nhóm 2)!\n\n"
            "Hướng dẫn sử dụng nhanh:\n"
            "- Bấm các nút 1 -> 9 ở cột bên trái để thực thi từng chức năng.\n"
            "- Mục 2 và Mục 5 sẽ vẽ trực tiếp đồ thị/biểu đồ lên tab 'Hình ảnh & Đồ thị'.\n"
            "- Ô 'Tham số thử nghiệm' cho phép đổi nhanh đường cong E(F_p) (ví dụ p=17 hoặc p=23)\n"
            "  và đổi bản tin thử nghiệm khi giảng viên yêu cầu chạy lại với tham số mới.\n"
        )

        # Tab 2: Hình ảnh & Đồ thị (Matplotlib Figure nhúng trực tiếp)
        self.chart_tab = ttk.Frame(self.notebook, padding=6)
        self.notebook.add(self.chart_tab, text="Hình ảnh & Đồ thị")

        self.chart_toolbar_top = ttk.Frame(self.chart_tab)
        self.chart_toolbar_top.pack(fill=tk.X, pady=(0, 4))
        self.chart_title_var = tk.StringVar(value="Chưa có đồ thị nào được vẽ. Hãy chọn mục 2, mục 5 hoặc mục 9.")
        ttk.Label(self.chart_toolbar_top, textvariable=self.chart_title_var, font=("Segoe UI", 10, "bold")).pack(
            side=tk.LEFT
        )

        self.chart_switcher_frame = ttk.Frame(self.chart_toolbar_top)
        self.chart_switcher_frame.pack(side=tk.RIGHT)

        self.chart_container = ttk.Frame(self.chart_tab)
        self.chart_container.pack(fill=tk.BOTH, expand=True)

    def _apply_curve_preset(self, preset: Dict[str, object]) -> None:
        self.p_var.set(str(preset["p"]))
        self.a_var.set(str(preset["a"]))
        self.b_var.set(str(preset["b"]))

    def _parse_curve_inputs(self) -> Optional[Tuple[int, int, int, Optional[Tuple[int, int]]]]:
        """Đọc và kiểm tra hợp lệ tham số (p, a, b) từ ô nhập liệu trên GUI."""
        try:
            p_val = int(self.p_var.get().strip())
            a_val = int(self.a_var.get().strip())
            b_val = int(self.b_var.get().strip())
        except ValueError:
            messagebox.showerror(
                "Lỗi dữ liệu đầu vào",
                "Các tham số đường cong p, a, b phải là số nguyên hợp lệ!",
            )
            return None

        if p_val > 997:
            messagebox.showwarning(
                "Giới hạn trực quan hóa",
                "Tham số p cho phần minh họa trường nhỏ nên <= 997 để liệt kê và vẽ rõ tập điểm.",
            )
            return None

        gen: Optional[Tuple[int, int]] = None
        if (
            p_val == DEMO_CURVE_PARAMS["p"]
            and a_val % p_val == DEMO_CURVE_PARAMS["a"] % p_val
            and b_val % p_val == DEMO_CURVE_PARAMS["b"] % p_val
        ):
            gen = DEMO_CURVE_PARAMS["generator"]
        elif (
            p_val == ALT_CURVE_PARAMS["p"]
            and a_val % p_val == ALT_CURVE_PARAMS["a"] % p_val
            and b_val % p_val == ALT_CURVE_PARAMS["b"] % p_val
        ):
            gen = ALT_CURVE_PARAMS["generator"]

        return p_val, a_val, b_val, gen

    def _on_close(self) -> None:
        self._clear_charts()
        self.root.destroy()

    def _set_text(self, content: str) -> None:
        self.output_text.configure(state=tk.NORMAL)
        self.output_text.delete("1.0", tk.END)
        self.output_text.insert(tk.END, content)
        self.output_text.configure(state=tk.DISABLED)

    def _set_busy(self, busy: bool, status_text: str) -> None:
        self._is_running = busy
        self.status_var.set(f"Trạng thái: {status_text}")
        state = tk.DISABLED if busy else tk.NORMAL
        for btn in self.buttons:
            btn.configure(state=state)

    def _clear_charts(self) -> None:
        for fig in self._current_figures:
            if getattr(fig, "canvas", None) is not None:
                fig.canvas.toolbar = None
        self._current_figures.clear()
        for widget in self._canvas_widgets:
            widget.destroy()
        self._canvas_widgets.clear()
        for child in self.chart_switcher_frame.winfo_children():
            child.destroy()

    def _render_figures(self, named_figures: Dict[str, Figure], header_title: str) -> None:
        """Nhúng một hoặc nhiều Figure Matplotlib trực tiếp lên màn hình Tab Đồ thị."""
        self._clear_charts()
        self.chart_title_var.set(header_title)

        frames: Dict[str, ttk.Frame] = {}
        for name, fig in named_figures.items():
            self._current_figures.append(fig)
            holder = ttk.Frame(self.chart_container)
            canvas = FigureCanvasTkAgg(fig, master=holder)
            canvas.draw()
            toolbar = NavigationToolbar2Tk(canvas, holder)
            toolbar.update()
            toolbar.pack(side=tk.TOP, fill=tk.X)
            canvas.get_tk_widget().pack(side=tk.TOP, fill=tk.BOTH, expand=True)
            frames[name] = holder
            self._canvas_widgets.append(holder)

        def show_frame(target_name: str) -> None:
            for frm in frames.values():
                frm.pack_forget()
            frames[target_name].pack(fill=tk.BOTH, expand=True)

        names = list(named_figures.keys())
        if len(names) > 1:
            for fname in names:
                btn = ttk.Button(
                    self.chart_switcher_frame,
                    text=fname,
                    command=lambda n=fname: show_frame(n),
                )
                btn.pack(side=tk.LEFT, padx=3)

        if names:
            show_frame(names[0])
            self.notebook.select(self.chart_tab)

    def _run_in_thread(
        self,
        task_name: str,
        worker_fn: Callable[[], object],
        on_success: Optional[Callable[[object, str], Optional[str]]] = None,
        switch_to_text: bool = True,
    ) -> None:
        if self._is_running:
            return
        self._set_busy(True, f"Đang chạy: {task_name}...")

        def target() -> None:
            buf = io.StringIO()
            try:
                with contextlib.redirect_stdout(buf):
                    res = worker_fn()
                captured = buf.getvalue()
                self.root.after(0, lambda: self._handle_done(task_name, res, captured, on_success, switch_to_text))
            except Exception as exc:
                err_msg = str(exc)
                self.root.after(0, lambda: self._handle_error(task_name, err_msg))

        threading.Thread(target=target, daemon=True).start()

    def _handle_done(
        self,
        task_name: str,
        res: object,
        captured: str,
        on_success: Optional[Callable[[object, str], Optional[str]]],
        switch_to_text: bool,
    ) -> None:
        if captured.strip():
            self._set_text(captured)
        if switch_to_text:
            self.notebook.select(self.text_tab)
        custom_status: Optional[str] = None
        if on_success is not None:
            custom_status = on_success(res, captured)
        self._set_busy(False, custom_status or f"Hoàn tất: {task_name}")

    def _handle_error(self, task_name: str, err_msg: str) -> None:
        self._set_busy(False, f"Lỗi khi chạy: {task_name}")
        messagebox.showerror("Lỗi thực thi", f"Không thể thực hiện '{task_name}':\n{err_msg}")

    # --- CÁC HÀM XỬ LÝ TỪNG NÚT ---
    def _action_ecc_math(self) -> None:
        parsed = self._parse_curve_inputs()
        if parsed is None:
            return
        p_val, a_val, b_val, gen = parsed
        self._run_in_thread(
            "Phép toán ECC trên F_p",
            lambda: ecc_field.run_demo(
                save_evidence=True,
                p=p_val,
                a=a_val,
                b=b_val,
                generator_coords=gen,
            ),
        )

    def _action_plot_curve(self) -> None:
        parsed = self._parse_curve_inputs()
        if parsed is None:
            return
        p_val, a_val, b_val, gen = parsed

        def work() -> Dict[str, object]:
            curve = EllipticCurve(p=p_val, a=a_val, b=b_val)
            g = Point(*gen) if gen is not None else find_sample_generator(curve)
            highlights = {
                "G": g,
                "2G": curve.scalar_mul(2, g),
                "3G": curve.scalar_mul(3, g),
            }
            saved_path = visualization.plot_curve_points(curve, highlight_points=highlights)
            print(f"[Thành công] Đã vẽ đồ thị đường cong {curve} và lưu tại:\n  {saved_path}")
            return {"curve": curve, "highlights": highlights}

        def done(res: object, _captured: str) -> Optional[str]:
            data = res  # type: ignore[assignment]
            curve_obj: EllipticCurve = data["curve"]  # type: ignore[index]
            fig = visualization.build_curve_figure(curve_obj, highlight_points=data["highlights"])  # type: ignore[index]
            self._render_figures(
                {f"Đồ thị E(F_{curve_obj.p})": fig},
                header_title=f"Đồ thị đường cong Elliptic {curve_obj}",
            )
            return None

        self._run_in_thread("Vẽ đồ thị đường cong Elliptic", work, on_success=done, switch_to_text=False)

    def _action_ecdh_manual(self) -> None:
        parsed = self._parse_curve_inputs()
        if parsed is None:
            return
        p_val, a_val, b_val, _ = parsed
        msg = self.msg_var.get()
        self._run_in_thread(
            "ECDH tự cài đặt",
            lambda: ecdh.run_demo(save_evidence=True, p=p_val, a=a_val, b=b_val, message=msg),
        )

    def _action_ecdh_library(self) -> None:
        msg = self.msg_var.get()
        self._run_in_thread(
            "ECDH bằng thư viện cryptography",
            lambda: ecdh_lib.run_demo(save_evidence=True, message=msg),
        )

    def _action_benchmark(self) -> None:
        def done(rows: object, _captured: str) -> Optional[str]:
            figs = visualization.build_benchmark_figures(rows)  # type: ignore[arg-type]
            self._render_figures(
                {
                    "Biểu đồ Thời gian (ms)": figs["time_fig"],
                    "Biểu đồ Kích thước (bytes)": figs["size_fig"],
                },
                header_title="Biểu đồ so sánh hiệu năng & kích thước: ECC P-256 vs RSA-3072",
            )
            return None

        self._run_in_thread(
            "Benchmark ECC P-256 vs RSA-3072",
            lambda: benchmark.run_benchmark(save_evidence=True),
            on_success=done,
            switch_to_text=False,
        )

    def _action_mitm_attack(self) -> None:
        msg = self.msg_var.get()
        self._run_in_thread(
            "Mô phỏng tấn công MITM",
            lambda: mitm_attack.run_demo(save_evidence=True, message=msg),
        )

    def _action_mitm_defense(self) -> None:
        msg = self.msg_var.get()
        self._run_in_thread(
            "Phòng chống MITM bằng ECDSA",
            lambda: mitm_defense.run_demo(save_evidence=True, message=msg),
        )

    def _action_run_tests(self) -> None:
        def work() -> int:
            rc, out = execute_pytest_and_save_report()
            print(out)
            return rc

        def done(rc: object, _captured: str) -> Optional[str]:
            if rc != 0:
                messagebox.showwarning(
                    "Cảnh báo kiểm thử",
                    f"Bộ kiểm thử pytest kết thúc với mã lỗi {rc}. Vui lòng xem chi tiết ở tab Kết quả & Nhật ký.",
                )
                return "Cảnh báo: Có ca kiểm thử pytest THẤT BẠI"
            return "Hoàn tất: Kiểm thử pytest (100% PASS)"

        self._run_in_thread("Chạy bộ kiểm thử pytest", work, on_success=done)

    def _action_run_all(self) -> None:
        parsed = self._parse_curve_inputs()
        if parsed is None:
            return
        p_val, a_val, b_val, gen = parsed
        msg = self.msg_var.get()

        def work() -> Dict[str, object]:
            ecc_field.run_demo(save_evidence=True, p=p_val, a=a_val, b=b_val, generator_coords=gen)
            print()
            curve = EllipticCurve(p=p_val, a=a_val, b=b_val)
            g = Point(*gen) if gen is not None else find_sample_generator(curve)
            highlights = {"G": g, "2G": curve.scalar_mul(2, g), "3G": curve.scalar_mul(3, g)}
            saved_curve = visualization.plot_curve_points(curve, highlight_points=highlights)
            print(f"[Đồ thị ECC] Đã lưu tại: {saved_curve}\n")

            ecdh.run_demo(save_evidence=True, p=p_val, a=a_val, b=b_val, message=msg)
            print()
            ecdh_lib.run_demo(save_evidence=True, message=msg)
            print()
            rows = benchmark.run_benchmark(save_evidence=True)
            print()
            mitm_attack.run_demo(save_evidence=True, message=msg)
            print()
            mitm_defense.run_demo(save_evidence=True, message=msg)
            print()

            rc, pytest_out = execute_pytest_and_save_report()
            print(pytest_out)

            return {"curve": curve, "highlights": highlights, "rows": rows, "pytest_rc": rc}

        def done(res: object, _captured: str) -> Optional[str]:
            data = res  # type: ignore[assignment]
            curve_obj: EllipticCurve = data["curve"]  # type: ignore[index]
            curve_fig = visualization.build_curve_figure(curve_obj, highlight_points=data["highlights"])  # type: ignore[index]
            bench_figs = visualization.build_benchmark_figures(data["rows"])  # type: ignore[index]
            self._render_figures(
                {
                    f"Đồ thị E(F_{curve_obj.p})": curve_fig,
                    "Benchmark Thời gian": bench_figs["time_fig"],
                    "Benchmark Kích thước": bench_figs["size_fig"],
                },
                header_title="Toàn bộ biểu đồ & đồ thị của Đề tài 10",
            )
            if data["pytest_rc"] != 0:  # type: ignore[index]
                return "Cảnh báo: Đã chạy Demo nhưng có test pytest THẤT BẠI"
            return "Hoàn tất: Toàn bộ Demo & Pytest (100% PASS)"

        self._run_in_thread("Chạy toàn bộ Demo (1 -> 8)", work, on_success=done, switch_to_text=False)


def launch_gui() -> None:
    """Khởi chạy cửa sổ giao diện đồ họa chính."""
    root = tk.Tk()
    DeTai10GUI(root)
    root.mainloop()


if __name__ == "__main__":
    launch_gui()
