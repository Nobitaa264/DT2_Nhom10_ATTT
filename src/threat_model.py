"""
Module mô hình hóa mối đe dọa (Threat Model) cho giao thức trao đổi khóa ECDH.
Tác giả: Nguyễn Đình Minh Đạt - 3120224028 (Thành viên 6 – Bảo mật giao thức, MITM và Phòng chống).

Tài liệu tham chiếu:
- NIST SP 800-56A (Key Establishment Using Discrete Logarithm Cryptography)
- NIST FIPS 186-5 (Digital Signature Standard - ECDSA)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class ThreatModelSummary:
    """Cấu trúc mô tả mô hình mối đe dọa cho ECDH trên kênh công khai."""

    assets: List[str]
    security_goals: List[str]
    legitimate_parties: List[str]
    adversary_capabilities: List[str]
    channel_assumptions: str
    ecdh_weakness: str
    defense_assumption: str
    residual_risks: str


def get_ecdh_threat_model() -> ThreatModelSummary:
    """Khởi tạo và trả về mô hình mối đe dọa chuẩn cho bài toán ECDH."""
    return ThreatModelSummary(
        assets=[
            "Khóa bí mật chung (Shared Secret S) thiết lập giữa Alice và Bob.",
            "Khóa phiên đối xứng (AES-256-GCM key) dẫn xuất từ HKDF-SHA256.",
            "Khóa riêng định danh dài hạn (ECDSA Identity Private Key) của Alice và Bob.",
            "Nội dung thông điệp mật truyền giữa Alice và Bob.",
        ],
        security_goals=[
            "Tính bí mật (Confidentiality): Chỉ Alice và Bob đọc được nội dung bản rõ.",
            "Tính toàn vẹn (Integrity): Mọi chỉnh sửa trái phép trên bản mã hoặc khóa trao đổi đều bị phát hiện.",
            "Tính xác thực thực thể (Entity Authentication): Khóa công khai ECDH nhận được thực sự thuộc về đúng đối phương hợp lệ.",
            "Tính sẵn sàng (Availability): Phát hiện sớm can thiệp để hủy phiên không an toàn (lưu ý kẻ tấn công kiểm soát kênh vẫn có thể gây DoS bằng cách hủy gói tin).",
        ],
        legitimate_parties=[
            "Alice (Initiator): Bên khởi tạo phiên trao đổi khóa ECDH.",
            "Bob (Responder): Bên phản hồi phiên trao đổi khóa ECDH.",
        ],
        adversary_capabilities=[
            "Mallory (Active Adversary / Dolev-Yao MITM): Kiểm soát hoàn toàn kênh truyền công khai.",
            "Nghe lén (Eavesdropping) toàn bộ khóa công khai, salt, nonce và bản mã đi qua kênh.",
            "Chặn (Intercept), xóa bỏ, phát lại (Replay), chỉnh sửa hoặc thay thế khóa công khai ECDH.",
            "Tự sinh các cặp khóa ECDH và ECDSA hợp lệ của riêng mình để mạo danh đối phương.",
            "Giới hạn hợp lý: Mallory KHÔNG biết khóa riêng của Alice/Bob và không phá được bài toán ECDLP trên P-256.",
        ],
        channel_assumptions=(
            "Kênh truyền thông công khai (không đáng tin cậy): Mọi dữ liệu gửi đi đều có thể "
            "bị Mallory quan sát, chặn, phát lại hoặc thay thế trước khi đến bên nhận."
        ),
        ecdh_weakness=(
            "ECDH thuần túy chỉ đảm bảo hai bên tính được chung một bí mật nếu nhận đúng khóa công khai của nhau, "
            "nhưng KHÔNG cung cấp cơ chế xác thực danh tính chủ sở hữu khóa công khai. "
            "Do đó, ECDH không xác thực dễ bị tấn công Man-in-the-Middle (MITM)."
        ),
        defense_assumption=(
            "Khi bổ sung chữ ký số ECDSA để xác thực khóa phiên ECDH, hệ thống yêu cầu giả định tin cậy gốc: "
            "khóa công khai định danh dài hạn (Identity Public Key) của Alice và Bob phải được phân phối và "
            "xác thực từ trước (ví dụ qua CA/PKI hoặc đối chiếu fingerprint SHA-256 ngoài băng tại `data/demo_keys/`). "
            "Nếu không có gốc tin cậy cho khóa xác minh ECDSA, bản thân ECDSA cũng không tự động chống được MITM."
        ),
        residual_risks=(
            "Rủi ro còn lại sau khi dùng ECDSA: (1) Nếu khóa riêng định danh dài hạn bị lộ, kẻ tấn công có thể mạo danh "
            "(tuy nhiên các phiên cũ vẫn an toàn nhờ tính chất Forward Secrecy của khóa ECDH tạm thời); "
            "(2) Mallory kiểm soát đường truyền vẫn có thể chặn/hủy gói tin gây từ chối dịch vụ (DoS - ảnh hưởng tính Sẵn sàng)."
        ),
    )


def get_before_after_comparison() -> List[Dict[str, str]]:
    """Trả về bảng so sánh trước và sau khi áp dụng phòng thủ ECDSA."""
    return [
        {
            "criteria": "Trao đổi khóa",
            "unauthenticated": "Thành công",
            "authenticated": "Thành công nếu chữ ký & ngữ cảnh hợp lệ",
        },
        {
            "criteria": "Nguy cơ thay thế khóa",
            "unauthenticated": "Có (không bị phát hiện)",
            "authenticated": "Bị phát hiện ngay lập tức",
        },
        {
            "criteria": "MITM",
            "unauthenticated": "Thành công (đọc & sửa tin)",
            "authenticated": "Bị từ chối (hủy phiên an toàn)",
        },
        {
            "criteria": "Xác thực danh tính",
            "unauthenticated": "Không",
            "authenticated": "Có, dựa trên khóa định danh tin cậy",
        },
        {
            "criteria": "Chống phát lại (Replay)",
            "unauthenticated": "Không",
            "authenticated": "Có, nhờ gắn Session ID & bộ nhớ phiên",
        },
        {
            "criteria": "Kết quả",
            "unauthenticated": "Không an toàn trước MITM",
            "authenticated": "Phòng chống MITM trong mô hình giả định",
        },
    ]


def format_threat_model_report() -> str:
    """Định dạng báo cáo mô hình mối đe dọa bằng tiếng Việt dễ đọc."""
    tm = get_ecdh_threat_model()
    lines = [
        "=" * 72,
        "MÔ HÌNH MỐI ĐE DỌA (THREAT MODEL) – GIAO THỨC ECDH",
        "=" * 72,
        "1. Tài sản cần bảo vệ:",
        *[f"   - {a}" for a in tm.assets],
        "2. Mục tiêu bảo mật (Confidentiality, Integrity, Authentication, Availability):",
        *[f"   - {g}" for g in tm.security_goals],
        "3. Các bên tham gia hợp lệ:",
        *[f"   - {p}" for p in tm.legitimate_parties],
        "4. Giả định kênh truyền thông:",
        f"   - {tm.channel_assumptions}",
        "5. Năng lực kẻ tấn công Mallory:",
        *[f"   - {c}" for c in tm.adversary_capabilities],
        "6. Điểm yếu cốt lõi của ECDH thuần túy:",
        f"   - {tm.ecdh_weakness}",
        "7. Giả định tin cậy khi phòng chống bằng ECDSA:",
        f"   - {tm.defense_assumption}",
        "8. Rủi ro an toàn còn lại:",
        f"   - {tm.residual_risks}",
    ]
    return "\n".join(lines)


def format_comparison_table() -> str:
    """Định dạng bảng so sánh trước và sau phòng thủ."""
    rows = get_before_after_comparison()
    lines = [
        "--- BẢNG SO SÁNH TRƯỚC VÀ SAU PHÒNG THỦ MITM ---",
        f"{'Tiêu chí':<24} | {'ECDH không xác thực':<28} | {'ECDH có xác thực bằng ECDSA':<40}",
        "-" * 98,
    ]
    for r in rows:
        lines.append(f"{r['criteria']:<24} | {r['unauthenticated']:<28} | {r['authenticated']:<40}")
    return "\n".join(lines)
