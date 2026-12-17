"""
Chương trình chính cho Dự án Đề tài 10 (Nhóm 2):
Mật mã đường cong Elliptic (ECC) – Giao thức ECDH – So sánh ECC với RSA & Phòng chống MITM.
Tác giả: Nguyễn Đình Minh Đạt - 3120224028 (Thành viên 6 – Tích hợp hệ thống).

Chạy giao diện đồ họa (mặc định, hiển thị cửa sổ mới & vẽ đồ thị trực tiếp):
    python main.py
Chạy giao diện dòng lệnh (CLI menu tiếng Việt):
    python main.py --cli
Hoặc chạy toàn bộ demo tự động:
    python main.py --run-all
"""

from __future__ import annotations

import argparse
import sys

from config.settings import configure_utf8_console, ensure_directories
from src import benchmark, ecc_field, ecdh, ecdh_lib, gui, mitm_attack, mitm_defense, visualization


def run_pytest_suite() -> int:
    """Chạy toàn bộ bộ kiểm thử pytest và lưu báo cáo vào evidence/test_results/."""
    configure_utf8_console()
    ensure_directories()
    print("\n[Mô tả] Chạy bộ kiểm thử tự động pytest để xác minh toán học ECC, ECDH, MITM và ECDSA.\n")
    returncode, full_msg = gui.execute_pytest_and_save_report()
    print(full_msg)
    return returncode


def run_all_demos() -> int:
    """Chạy tuần tự toàn bộ các chức năng, tạo đầy đủ minh chứng và trả về mã thoát."""
    configure_utf8_console()
    ensure_directories()
    print("\n>>> BẮT ĐẦU CHẠY TOÀN BỘ CHƯƠNG TRÌNH DEMO ĐỀ TÀI 10 (NHÓM 2) <<<\n")

    print("\n[1/8] Toán học ECC trên trường hữu hạn nhỏ...")
    ecc_field.run_demo(save_evidence=True)

    print("\n[2/8] Vẽ đồ thị đường cong Elliptic...")
    visualization.run_demo()

    print("\n[3/8] Giao thức ECDH tự cài đặt (Phiên bản A)...")
    ecdh.run_demo(save_evidence=True)

    print("\n[4/8] Giao thức ECDH bằng thư viện cryptography (Phiên bản B)...")
    ecdh_lib.run_demo(save_evidence=True)

    print("\n[5/8] Benchmark so sánh ECC P-256 và RSA-3072...")
    benchmark.run_demo()

    print("\n[6/8] Mô phỏng tấn công MITM vào ECDH không xác thực...")
    mitm_attack.run_demo(save_evidence=True)

    print("\n[7/8] Mô phỏng phòng chống MITM bằng chữ ký số ECDSA...")
    mitm_defense.run_demo(save_evidence=True)

    print("\n[8/8] Chạy bộ kiểm thử tự động pytest...")
    rc = run_pytest_suite()

    if rc == 0:
        print("\n>>> HOÀN TẤT TOÀN BỘ CHƯƠNG TRÌNH DEMO VÀ XUẤT MINH CHỨNG (100% PASS) <<<\n")
    else:
        print(f"\n[Cảnh báo] Bộ kiểm thử pytest kết thúc với mã lỗi {rc}.\n")
    return rc


def print_menu() -> None:
    """Hiển thị menu điều khiển tiếng Việt."""
    print(
        """
=========================================
   ĐỀ TÀI 10 (NHÓM 2): ECC - ECDH - RSA
=========================================

1. Minh họa phép toán ECC trên trường hữu hạn
2. Vẽ đồ thị đường cong elliptic
3. Thực hiện ECDH tự cài đặt
4. Thực hiện ECDH bằng thư viện
5. So sánh hiệu năng ECC và RSA
6. Mô phỏng tấn công MITM
7. Mô phỏng phòng chống MITM bằng ECDSA
8. Chạy toàn bộ kiểm thử
9. Chạy toàn bộ chương trình demo
0. Thoát

========================================="""
    )


def interactive_menu() -> None:
    """Vòng lặp menu tương tác trên dòng lệnh."""
    configure_utf8_console()
    ensure_directories()
    actions = {
        "1": (
            "Minh họa phép toán cộng, nhân đôi, nhân vô hướng, điểm vô cực và Hasse bound trên E(F_p).",
            lambda: ecc_field.run_demo(save_evidence=True),
        ),
        "2": (
            "Vẽ biểu đồ tập điểm của đường cong Elliptic y^2 = x^3 + 2x + 2 (mod 17) và lưu file PNG.",
            visualization.run_demo,
        ),
        "3": (
            "Thực hiện ECDH tự cài đặt trên đường cong nhỏ + HKDF-SHA256 + AES-GCM (minh họa).",
            lambda: ecdh.run_demo(save_evidence=True),
        ),
        "4": (
            "Thực hiện ECDH chuẩn SECP256R1 (P-256) bằng thư viện `cryptography` và đối chiếu.",
            lambda: ecdh_lib.run_demo(save_evidence=True),
        ),
        "5": (
            "Đo thực tế thời gian sinh khóa, ký, xác minh và kích thước khóa/chữ ký giữa ECC P-256 và RSA-3072.",
            benchmark.run_demo,
        ),
        "6": (
            "Mô phỏng cục bộ kẻ tấn công Mallory chặn và thay thế khóa công khai ECDH (MITM).",
            lambda: mitm_attack.run_demo(save_evidence=True),
        ),
        "7": (
            "Mô phỏng phòng chống MITM bằng chữ ký số ECDSA gắn ngữ cảnh phiên & khóa mẫu demo.",
            lambda: mitm_defense.run_demo(save_evidence=True),
        ),
        "8": (
            "Chạy toàn bộ các test case kiểm thử bằng pytest.",
            run_pytest_suite,
        ),
        "9": (
            "Chạy tuần tự tất cả chức năng từ 1 đến 8 để tạo đầy đủ minh chứng.",
            run_all_demos,
        ),
    }

    while True:
        print_menu()
        try:
            choice = input("Nhập lựa chọn: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nĐã nhận tín hiệu thoát. Tạm biệt!")
            break

        if choice == "0":
            print("Đã thoát chương trình. Hẹn gặp lại!")
            break

        if choice not in actions:
            print("[Lỗi] Lựa chọn không hợp lệ. Vui lòng nhập số từ 0 đến 9.")
            continue

        desc, handler = actions[choice]
        print(f"\n[Giới thiệu chức năng] {desc}\n")
        try:
            handler()
        except Exception as exc:
            print(f"\n[Lỗi thực thi] Đã xảy ra lỗi: {exc}")

        try:
            input("\nNhấn Enter để quay lại menu chính...")
        except (EOFError, KeyboardInterrupt):
            print("\nThoát chương trình.")
            break


def main() -> None:
    """Điểm vào chính của chương trình."""
    configure_utf8_console()
    parser = argparse.ArgumentParser(description="Đề tài 10 (Nhóm 2): ECC - ECDH - RSA - MITM")
    parser.add_argument(
        "--cli",
        action="store_true",
        help="Mở giao diện menu dòng lệnh trên terminal thay vì cửa sổ GUI.",
    )
    parser.add_argument(
        "--run-all",
        action="store_true",
        help="Chạy tự động toàn bộ demo và kiểm thử rồi thoát.",
    )
    args = parser.parse_args()

    if args.run_all:
        rc = run_all_demos()
        if rc != 0:
            sys.exit(rc)
    elif args.cli:
        interactive_menu()
    else:
        gui.launch_gui()


if __name__ == "__main__":
    main()
