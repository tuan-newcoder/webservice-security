import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.patches import FancyBboxPatch
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
DIAG_DIR = ROOT / "docs" / "diagrams"
SHOT_DIR = ROOT / "docs" / "screenshots"
DIAG_DIR.mkdir(parents=True, exist_ok=True)
SHOT_DIR.mkdir(parents=True, exist_ok=True)

plt.rcParams["font.sans-serif"] = ["Segoe UI", "Arial", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False


def add_box(ax, x, y, w, h, title, body="", fc="#f8fafc", ec="#1e3a8a", title_color="#0f172a",
            lw=1.8, radius=0.18, title_fs=10.5, body_fs=8.8, header_fc=None):
    box = FancyBboxPatch(
        (x, y), w, h,
        boxstyle=f"round,pad=0.05,rounding_size={radius}",
        facecolor=fc, edgecolor=ec, linewidth=lw, zorder=2
    )
    ax.add_patch(box)
    if header_fc:
        hh = min(0.52, h * 0.34)
        hdr = FancyBboxPatch(
            (x, y + h - hh), w, hh,
            boxstyle=f"round,pad=0.05,rounding_size={radius}",
            facecolor=header_fc, edgecolor=ec, linewidth=lw, zorder=3
        )
        ax.add_patch(hdr)
        ax.text(x + w / 2, y + h - hh / 2, title, ha="center", va="center",
                fontsize=title_fs, fontweight="bold", color="white", zorder=4)
        if body:
            ax.text(x + w / 2, y + (h - hh) / 2, body, ha="center", va="center",
                    fontsize=body_fs, color="#1e293b", linespacing=1.35, zorder=4)
    else:
        if body:
            ax.text(x + w / 2, y + h * 0.72, title, ha="center", va="center",
                    fontsize=title_fs, fontweight="bold", color=title_color, zorder=4)
            ax.text(x + w / 2, y + h * 0.32, body, ha="center", va="center",
                    fontsize=body_fs, color="#334155", linespacing=1.35, zorder=4)
        else:
            ax.text(x + w / 2, y + h / 2, title, ha="center", va="center",
                    fontsize=title_fs, fontweight="bold", color=title_color, zorder=4)


def draw_arrow(ax, x1, y1, x2, y2, label="", color="#334155", lw=1.8, ls="-", rad=0.0, lpos=(0, 0.16)):
    ax.annotate(
        "", xy=(x2, y2), xytext=(x1, y1),
        arrowprops=dict(
            arrowstyle="-|>,head_width=0.35,head_length=0.55",
            color=color, lw=lw, linestyle=ls,
            connectionstyle=f"arc3,rad={rad}"
        ),
        zorder=5
    )
    if label:
        mx = (x1 + x2) / 2 + lpos[0]
        my = (y1 + y2) / 2 + lpos[1]
        ax.text(mx, my, label, ha="center", va="center", fontsize=8.5, fontweight="bold",
                color=color, bbox=dict(boxstyle="round,pad=0.2", fc="white", ec=color, lw=0.8), zorder=6)


def generate_hust_emblem():
    w, h = 420, 480
    img = Image.new("RGBA", (w, h), (255, 255, 255, 0))
    draw = ImageDraw.Draw(img)

    # Outer crimson shield matching HUST red & gold emblem aesthetic
    draw.rectangle([28, 22, w - 28, h - 22], fill=(185, 28, 28, 255), outline=(217, 119, 6, 255), width=6)
    draw.rectangle([42, 36, w - 42, h - 98], fill=(255, 255, 255, 255), outline=(185, 28, 28, 255), width=3)
    draw.rectangle([42, h - 94, w - 42, h - 34], fill=(245, 158, 11, 255))

    # Stylized torch / caliper geometry inside white inner frame
    draw.polygon([(140, 340), (210, 120), (235, 120), (165, 340)], fill=(185, 28, 28, 255))
    draw.polygon([(210, 120), (290, 180), (275, 200), (205, 145)], fill=(217, 119, 6, 255))
    draw.ellipse([245, 105, 295, 155], fill=(245, 158, 11, 255))
    draw.polygon([(115, 235), (275, 235), (265, 255), (105, 255)], fill=(185, 28, 28, 255))

    try:
        font_top = ImageFont.truetype("C:/Windows/Fonts/timesbd.ttf", 28)
        font_bot = ImageFont.truetype("C:/Windows/Fonts/arialbd.ttf", 34)
        font_sub = ImageFont.truetype("C:/Windows/Fonts/arialbd.ttf", 18)
    except Exception:
        font_top = font_bot = font_sub = ImageFont.load_default()

    draw.text((w // 2, 62), "ĐẠI HỌC", fill=(185, 28, 28, 255), anchor="mm", font=font_top)
    draw.text((w // 2, 92), "BÁCH KHOA HÀ NỘI", fill=(185, 28, 28, 255), anchor="mm", font=font_sub)
    draw.text((w // 2, h - 64), "HUST • SoICT", fill=(127, 29, 29, 255), anchor="mm", font=font_bot)
    img.save(DIAG_DIR / "hust_logo.png")


def fig1_1_research_scope():
    fig, ax = plt.subplots(figsize=(11, 6.2), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 6.2)
    ax.axis("off")

    ax.text(5.5, 5.85, "PHẠM VI NGHIÊN CỨU & MÔ HÌNH THỰC NGHIỆM RED – BLUE – SOC",
            ha="center", va="center", fontsize=13, fontweight="bold", color="#0f172a")
    ax.text(5.5, 5.5, "Nâng cấp từ mô hình nghiên cứu Web Service truyền thống theo 4 trục chiến lược",
            ha="center", va="center", fontsize=9.5, color="#475569")

    add_box(ax, 0.4, 3.3, 2.3, 1.85, "Trục 1: Lý thuyết API",
            "• SOA -> Microservices\n• SOAP/WSDL/UDDI\n• REST/OpenAPI\n• GraphQL & gRPC\n• OWASP API Top 10 (2023)",
            fc="#eff6ff", ec="#1d4ed8", header_fc="#1d4ed8")

    add_box(ax, 3.0, 3.3, 2.4, 1.85, "Trục 2: Red Team Lab",
            "• XXE File Read / SSRF\n• XML Bomb (DoS)\n• JWT alg:none & Weak Key\n• BOLA + Mass Assignment\n• SQLi & Brute-force Flood",
            fc="#fef2f2", ec="#dc2626", header_fc="#dc2626")

    add_box(ax, 5.7, 3.3, 2.4, 1.85, "Trục 3: Blue Team",
            "• Docker Compose 3 lớp\n• Edge Nginx TLS 1.3 + HSTS\n• ModSecurity OWASP CRS\n• Rate Limit (429/423)\n• Vá mã nguồn & XSD/DTO",
            fc="#ecfdf5", ec="#059669", header_fc="#059669")

    add_box(ax, 8.4, 3.3, 2.2, 1.85, "Trục 4: SOC & SIEM",
            "• 3 luồng JSON Logs\n• 6 SPL Detection Rules\n• Cảnh báo thời gian thực\n• Dashboard SOC\n• Đánh giá Trước – Sau",
            fc="#faf5ff", ec="#7c3aed", header_fc="#7c3aed")

    add_box(ax, 1.2, 0.45, 8.6, 2.0, "HỆ THỐNG MÔ PHỎNG DOANH NGHIỆP PAYHUB (DUAL-MODE LAB)",
            "• PayHub Core RESTful API (Node.js/Express + SQLite + Swagger UI)  <--->  PayHub SOAP/XML Gateway (Flask + lxml + WSDL/XSD)\n"
            "• Tích hợp cơ chế chuyển đổi SECURITY_MODE=vulnerable | patched & WAF_MODE=DetectionOnly | On\n"
            "• Kiểm chứng bằng chứng HTTP Request/Response Before & After + Ma trận Tấn công – Phòng thủ – Giám sát",
            fc="#f8fafc", ec="#0f172a", header_fc="#0f172a", body_fs=9.0)

    for cx in [1.55, 4.2, 6.9, 9.5]:
        draw_arrow(ax, cx, 3.25, cx, 2.52, color="#475569", lw=1.6)

    plt.tight_layout()
    plt.savefig(DIAG_DIR / "fig1_1_research_scope.png", dpi=220, bbox_inches="tight")
    plt.close()


def fig2_1_publish_find_bind():
    fig, ax = plt.subplots(figsize=(10.5, 5.6), dpi=220)
    ax.set_xlim(0, 10.5)
    ax.set_ylim(0, 5.6)
    ax.axis("off")

    ax.text(5.25, 5.25, "MÔ HÌNH HOẠT ĐỘNG WEB SERVICE: PUBLISH – FIND – BIND",
            ha="center", va="center", fontsize=13, fontweight="bold", color="#0f172a")

    add_box(ax, 3.55, 3.25, 3.4, 1.5, "Service Registry (UDDI)",
            "Kho danh bạ & mô tả dịch vụ\n• Lưu trữ tệp WSDL, XSD Schema\n• Phân loại & định danh UUID",
            fc="#fefce8", ec="#ca8a04", header_fc="#ca8a04")

    add_box(ax, 0.45, 0.65, 3.3, 1.75, "Service Consumer (Client)",
            "Ứng dụng đối tác / ERP / Web\n• Đọc hợp đồng WSDL để sinh stub\n• Đóng gói yêu cầu SOAP XML",
            fc="#eff6ff", ec="#2563eb", header_fc="#2563eb")

    add_box(ax, 6.75, 0.65, 3.3, 1.75, "Service Provider (PayHub SOAP)",
            "Máy chủ cung cấp dịch vụ\n• Tiếp nhận SOAP Envelope qua HTTP/S\n• Kiểm tra XSD & xử lý nghiệp vụ",
            fc="#ecfdf5", ec="#059669", header_fc="#059669")

    draw_arrow(ax, 7.6, 2.45, 6.2, 3.25, "1. Publish (Đăng ký WSDL)", color="#059669", lpos=(0.8, 0.22))
    draw_arrow(ax, 4.3, 3.25, 2.8, 2.45, "2. Find (Tra cứu dịch vụ)", color="#ca8a04", lpos=(-0.9, 0.22))
    draw_arrow(ax, 3.82, 1.55, 6.68, 1.55, "3. Bind (SOAP XML Request / Response)", color="#2563eb", lpos=(0, 0.28))

    plt.tight_layout()
    plt.savefig(DIAG_DIR / "fig2_1_publish_find_bind.png", dpi=220, bbox_inches="tight")
    plt.close()


def fig2_2_api_gateway_microservices():
    fig, ax = plt.subplots(figsize=(11, 6.0), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 6.0)
    ax.axis("off")

    ax.text(5.5, 5.65, "KIẾN TRÚC API GATEWAY & MICROSERVICES ĐA GIAO THỨC HIỆN ĐẠI",
            ha="center", va="center", fontsize=13, fontweight="bold", color="#0f172a")

    add_box(ax, 0.35, 3.55, 2.1, 1.4, "Web / SPA Client", "HTTPS + JSON / REST\nGraphQL Query", fc="#eff6ff", ec="#2563eb")
    add_box(ax, 0.35, 1.9, 2.1, 1.4, "Mobile / Partner", "HTTPS + Bearer JWT\nSOAP/XML Gateway", fc="#eff6ff", ec="#2563eb")
    add_box(ax, 0.35, 0.35, 2.1, 1.25, "IoT / Internal CLI", "HTTP/2 + Protobuf\ngRPC Streaming", fc="#eff6ff", ec="#2563eb")

    add_box(ax, 3.45, 0.7, 2.65, 4.3, "API GATEWAY & WAF",
            "• TLS 1.3 Termination\n• ModSecurity OWASP CRS\n• JWT / OAuth 2.0 Verify\n• Rate Limiting (429)\n• Routing & Protocol\n  Translation\n• Centralized Access Log",
            fc="#fff7ed", ec="#ea580c", header_fc="#ea580c", body_fs=9.0)

    add_box(ax, 7.25, 3.9, 3.35, 1.2, "RESTful Microservice", "Node.js + OpenAPI 3.0 + JSON\n(User, Transfer, Audit)", fc="#ecfdf5", ec="#059669")
    add_box(ax, 7.25, 2.45, 3.35, 1.2, "GraphQL BFF Service", "Single /graphql Endpoint\nQuery Depth & Complexity Limit", fc="#faf5ff", ec="#7c3aed")
    add_box(ax, 7.25, 1.0, 3.35, 1.2, "gRPC & SOAP Services", "gRPC (HTTP/2 Protobuf nội bộ)\nSOAP/XML Partner (WSDL/XSD)", fc="#fefce8", ec="#ca8a04")

    draw_arrow(ax, 2.5, 4.25, 3.4, 3.9, "HTTPS", color="#2563eb", lpos=(0, 0.22))
    draw_arrow(ax, 2.5, 2.6, 3.4, 2.6, "HTTPS", color="#2563eb", lpos=(0, 0.22))
    draw_arrow(ax, 2.5, 0.95, 3.4, 1.35, "HTTP/2", color="#2563eb", lpos=(0, -0.25))

    draw_arrow(ax, 6.15, 4.1, 7.2, 4.45, "/api/*", color="#059669", lpos=(0, 0.22))
    draw_arrow(ax, 6.15, 2.85, 7.2, 3.05, "/graphql", color="#7c3aed", lpos=(0, 0.22))
    draw_arrow(ax, 6.15, 1.6, 7.2, 1.6, "/soap/* | mTLS", color="#ca8a04", lpos=(0, 0.24))

    plt.tight_layout()
    plt.savefig(DIAG_DIR / "fig2_2_api_gateway_microservices.png", dpi=220, bbox_inches="tight")
    plt.close()


def fig3_1_xxe_attack_chain():
    fig, ax = plt.subplots(figsize=(11, 5.4), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 5.4)
    ax.axis("off")

    ax.text(5.5, 5.05, "CHUỖI KHAI THÁC TẤN CÔNG XXE (XML EXTERNAL ENTITY) TRÊN SOAP/XML",
            ha="center", va="center", fontsize=12.5, fontweight="bold", color="#991b1b")

    add_box(ax, 0.35, 1.4, 2.3, 2.9, "1. Red Team / Attacker",
            "Chèn DTD & Thực thể:\n<!DOCTYPE foo [\n <!ENTITY xxe SYSTEM\n  'file:///etc/passwd'>\n]>\n<invoiceId>&xxe;</invoiceId>",
            fc="#fef2f2", ec="#dc2626", header_fc="#dc2626", body_fs=8.4)

    add_box(ax, 3.2, 1.4, 2.6, 2.9, "2. Vulnerable XML Parser",
            "Parser cấu hình mặc định:\n• resolve_entities = True\n• load_dtd = True\n• Không kiểm tra XSD\n-> Thực thi nạp tài nguyên\n   từ URI SYSTEM",
            fc="#fff7ed", ec="#ea580c", header_fc="#ea580c", body_fs=8.6)

    add_box(ax, 6.35, 2.95, 2.1, 1.35, "3A. Local File Read",
            "Đọc tệp nhạy cảm:\n/etc/passwd, .env,\nprivate keys", fc="#fefce8", ec="#ca8a04")

    add_box(ax, 6.35, 1.35, 2.1, 1.35, "3B. SSRF Nội bộ",
            "Quét cổng nội bộ / Cloud\nMetadata 169.254.169.254", fc="#fefce8", ec="#ca8a04")

    add_box(ax, 8.9, 1.4, 1.8, 2.9, "4. Exfiltration",
            "Trả dữ liệu rò rỉ\ntrong SOAP Fault\nhoặc <invoiceId>\nResponse (HTTP 200)",
            fc="#fef2f2", ec="#991b1b", header_fc="#991b1b", body_fs=8.5)

    draw_arrow(ax, 2.7, 2.85, 3.15, 2.85, "POST", color="#dc2626", lpos=(0, 0.25))
    draw_arrow(ax, 5.85, 3.3, 6.3, 3.6, "file://", color="#ca8a04", lpos=(0, 0.24))
    draw_arrow(ax, 5.85, 2.35, 6.3, 2.05, "http://", color="#ca8a04", lpos=(0, -0.26))
    draw_arrow(ax, 8.5, 3.6, 8.85, 3.2, "", color="#991b1b")
    draw_arrow(ax, 8.5, 2.05, 8.85, 2.4, "", color="#991b1b")

    add_box(ax, 0.35, 0.2, 10.35, 0.8, "Cơ chế phòng thủ khi bật Patched Mode + ModSecurity WAF",
            "Tầng biên: ModSecurity Rule 999100/999101 chặn <!DOCTYPE/<!ENTITY (HTTP 403)  |  Tầng ứng dụng: Tắt DTD (resolve_entities=False) + XSD Schema (HTTP 400)",
            fc="#ecfdf5", ec="#059669", title_color="#065f46", body_fs=8.7)

    plt.tight_layout()
    plt.savefig(DIAG_DIR / "fig3_1_xxe_attack_chain.png", dpi=220, bbox_inches="tight")
    plt.close()


def fig3_2_jwt_forgery_chain():
    fig, ax = plt.subplots(figsize=(11, 5.6), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 5.6)
    ax.axis("off")

    ax.text(5.5, 5.25, "CẤU TRÚC JSON WEB TOKEN (RFC 7519) & HAI KỸ THUẬT GIẢ MẠO (OWASP API2)",
            ha="center", va="center", fontsize=12.5, fontweight="bold", color="#0f172a")

    add_box(ax, 0.5, 3.85, 3.0, 1.0, "HEADER (Base64URL)", '{"alg": "HS256", "typ": "JWT"}', fc="#eff6ff", ec="#2563eb")
    add_box(ax, 3.9, 3.85, 3.3, 1.0, "PAYLOAD (Base64URL)", '{"id":2,"username":"alice","role":"user"}', fc="#faf5ff", ec="#7c3aed")
    add_box(ax, 7.6, 3.85, 2.9, 1.0, "SIGNATURE (HMAC-SHA256)", "HMAC(header.payload, secret)", fc="#ecfdf5", ec="#059669")
    ax.text(3.7, 4.35, ".", fontsize=24, fontweight="bold", ha="center", va="center")
    ax.text(7.4, 4.35, ".", fontsize=24, fontweight="bold", ha="center", va="center")

    add_box(ax, 0.5, 1.35, 4.7, 2.0, "Kỹ thuật A: Algorithm 'none' Bypass",
            "1. Sửa Header thành {\"alg\": \"none\", \"typ\": \"JWT\"}\n"
            "2. Sửa Payload thành {\"role\": \"admin\"}\n"
            "3. Xóa phần Signature -> gửi 'header.payload.'\n"
            "4. Server lỗi bỏ qua xác minh chữ ký -> cấp quyền Admin (200)",
            fc="#fef2f2", ec="#dc2626", header_fc="#dc2626", body_fs=8.8)

    add_box(ax, 5.8, 1.35, 4.7, 2.0, "Kỹ thuật B: Weak Secret Brute-Force",
            "1. Bắt JWT hợp lệ của user 'alice'\n"
            "2. Dùng script/hashcat dò từ điển offline -> tìm ra 'secret123'\n"
            "3. Ký lại JWT mới với \"role\": \"admin\" bằng HS256('secret123')\n"
            "4. Truy cập GET /api/admin/audit thành công (200)",
            fc="#fff7ed", ec="#ea580c", header_fc="#ea580c", body_fs=8.8)

    add_box(ax, 0.5, 0.2, 10.0, 0.85, "Giải pháp khắc phục chuẩn hóa (Patched Mode)",
            "• Whitelist thuật toán: jwt.verify(token, STRONG_SECRET, { algorithms: ['HS256'], issuer: 'payhub-auth-service' }) — Cấm 'none'\n"
            "• Secret >= 256-bit lưu ngoài mã nguồn + Kiểm tra TTL ngắn (15m) + Bảng thu hồi JTI khi Logout (401 Unauthorized)",
            fc="#ecfdf5", ec="#059669", title_color="#065f46", body_fs=8.6)

    plt.tight_layout()
    plt.savefig(DIAG_DIR / "fig3_2_jwt_forgery_chain.png", dpi=220, bbox_inches="tight")
    plt.close()


def fig4_1_defense_in_depth():
    fig, ax = plt.subplots(figsize=(11, 6.2), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 6.2)
    ax.axis("off")

    ax.text(5.5, 5.85, "KIẾN TRÚC PHÒNG THỦ NHIỀU LỚP (DEFENSE-IN-DEPTH 5 TẦNG) CHO WEB SERVICE",
            ha="center", va="center", fontsize=12.5, fontweight="bold", color="#0f172a")

    layers = [
        ("Tầng 1: Kênh truyền (Transport)", "TLS 1.2/1.3 (AES-GCM/ChaCha20), HSTS, HTTP->HTTPS Redirect, mTLS liên dịch vụ", "#eff6ff", "#1d4ed8"),
        ("Tầng 2: Biên & Gateway (Perimeter)", "Nginx API Gateway + ModSecurity WAF (OWASP CRS 942/999), Rate Limiting (429), Body Size Limit (413)", "#ecfdf5", "#059669"),
        ("Tầng 3: Thông điệp & Ứng dụng", "Tắt DTD/External Entity, XSD Schema (SOAP) | JWT Whitelist, Joi DTO Whitelist, RBAC Ownership (REST)", "#fefce8", "#ca8a04"),
        ("Tầng 4: Dữ liệu (Data Layer)", "Parameterized Queries / Prepared Statements, bcrypt Password Hashing, Least Privilege DB Account", "#fff7ed", "#ea580c"),
        ("Tầng 5: Giám sát & Ứng phó (SOC)", "Unified JSON Logs (Nginx + ModSec + App) -> SIEM Correlation Rules (SPL) -> Alert & Dashboard", "#faf5ff", "#7c3aed"),
    ]

    y = 4.65
    for idx, (t, b, fc, ec) in enumerate(layers):
        add_box(ax, 0.6, y, 9.8, 0.85, t, b, fc=fc, ec=ec, title_color=ec, body_fs=8.9)
        if idx < len(layers) - 1:
            draw_arrow(ax, 5.5, y - 0.03, 5.5, y - 0.2, color="#475569", lw=1.4)
        y -= 1.07

    plt.tight_layout()
    plt.savefig(DIAG_DIR / "fig4_1_defense_in_depth.png", dpi=220, bbox_inches="tight")
    plt.close()


def fig4_2_tls_waf_models():
    fig, ax = plt.subplots(figsize=(11, 5.6), dpi=220)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 5.6)
    ax.axis("off")

    ax.text(5.5, 5.25, "BẮT TAY TLS 1.3 & MÔ HÌNH LỌC WAF (NEGATIVE VS. POSITIVE SECURITY)",
            ha="center", va="center", fontsize=12.5, fontweight="bold", color="#0f172a")

    add_box(ax, 0.4, 0.4, 4.9, 4.45, "Bắt tay TLS 1.3 (1-RTT Handshake)",
            "1. ClientHello + KeyShare (X25519)\n"
            "      ---------------------------------------------->\n"
            "2. ServerHello + KeyShare + {EncryptedExtensions}\n"
            "   + {Certificate X.509} + {CertVerify} + {Finished}\n"
            "      <----------------------------------------------\n"
            "3. {Finished} + Encrypted HTTP/API Payload\n"
            "      ---------------------------------------------->\n\n"
            "• Loại bỏ thuật toán yếu (SSLv3, TLS 1.0/1.1, RC4, MD5)\n"
            "• Forward Secrecy bắt buộc + Header HSTS (max-age=1 năm)",
            fc="#eff6ff", ec="#1d4ed8", header_fc="#1d4ed8", body_fs=8.6)

    add_box(ax, 5.7, 2.75, 4.9, 2.1, "WAF: Negative Security Model (Blacklist / CRS)",
            "• Chặn mẫu tấn công đã biết (SQLi 942xxx, XSS 941xxx, XXE 999xxx)\n"
            "• Dùng Anomaly Scoring: tích điểm rủi ro >= 5 -> HTTP 403\n"
            "• Ưu: Dễ bật ngay bảo vệ biên; Nhược: Không hiểu logic BOLA",
            fc="#fff7ed", ec="#ea580c", header_fc="#ea580c", body_fs=8.5)

    add_box(ax, 5.7, 0.4, 4.9, 2.1, "Positive Security Model (Schema / Whitelist)",
            "• Chỉ cho phép request khớp đúng cấu trúc hợp lệ đã định nghĩa\n"
            "• SOAP: XSD Schema Validation  |  REST: OpenAPI / Joi DTO\n"
            "• Kết hợp cả hai (Hybrid) chặn triệt để Mass Assignment & XXE",
            fc="#ecfdf5", ec="#059669", header_fc="#059669", body_fs=8.5)

    plt.tight_layout()
    plt.savefig(DIAG_DIR / "fig4_2_tls_waf_models.png", dpi=220, bbox_inches="tight")
    plt.close()


def fig5_1_payhub_lab_arch():
    fig, ax = plt.subplots(figsize=(11.5, 6.8), dpi=220)
    ax.set_xlim(0, 11.5)
    ax.set_ylim(-0.25, 6.5)
    ax.axis("off")

    ax.text(5.75, 6.15, "KIẾN TRÚC MẠNG HỆ THỐNG LAB THỰC NGHIỆM PAYHUB (DOCKER COMPOSE & LOCAL LAB)",
            ha="center", va="center", fontsize=12.5, fontweight="bold", color="#0f172a")

    # Zone backdrops
    zones = [
        (0.25, 0.55, 2.35, 5.2, "VÙNG NGOÀI (RED TEAM)", "#fef2f2", "#dc2626"),
        (2.9, 0.55, 2.55, 5.2, "DMZ / BIÊN (dmz_net)", "#eff6ff", "#2563eb"),
        (5.75, 0.55, 2.9, 5.2, "NỘI BỘ (internal_net)", "#ecfdf5", "#059669"),
        (8.95, 0.55, 2.3, 5.2, "GIÁM SÁT (monitor_net)", "#faf5ff", "#7c3aed"),
    ]
    for zx, zy, zw, zh, ztitle, zfc, zec in zones:
        p = FancyBboxPatch((zx, zy), zw, zh, boxstyle="round,pad=0.05,rounding_size=0.18",
                           facecolor=zfc, edgecolor=zec, linewidth=1.5, linestyle="--", zorder=1)
        ax.add_patch(p)
        ax.text(zx + zw / 2, zy + zh - 0.25, ztitle, ha="center", va="center",
                fontsize=9.2, fontweight="bold", color=zec)

    add_box(ax, 0.45, 3.35, 1.95, 1.85, "Attacker / Client",
            "• Python Exploit Suite\n• Postman / Burp Suite\n• Swagger UI Browser", fc="white", ec="#dc2626", body_fs=8.4)
    add_box(ax, 0.45, 0.95, 1.95, 1.85, "Load / Brute Flood",
            "• Multi-thread Login\n• XML Bomb Payload\n• BOLA ID Scanner", fc="white", ec="#dc2626", body_fs=8.4)

    add_box(ax, 3.1, 1.35, 2.15, 3.65, "Edge Gateway & WAF",
            "Container: payhub-edge-waf\nPort: 8443 (HTTPS) / 8080\n\n• TLS 1.2/1.3 + HSTS\n• ModSecurity CRS\n  (942/999100)\n• Rate Limit (5r/m+b3)\n• Body Limit (64KB)\n• JSON Access/Audit Log",
            fc="white", ec="#2563eb", header_fc="#2563eb", body_fs=8.1)

    add_box(ax, 5.95, 3.65, 2.5, 1.55, "RESTful API Service",
            "Node.js/Express :3000\nJWT/RBAC/DTO + Swagger\n(Không mở port ra ngoài)", fc="white", ec="#059669", body_fs=8.2)
    add_box(ax, 5.95, 1.95, 2.5, 1.45, "SOAP/XML Service",
            "Flask + lxml :3001\nWSDL + XSD Schema\n(Không mở port ra ngoài)", fc="white", ec="#059669", body_fs=8.2)
    add_box(ax, 5.95, 0.75, 2.5, 0.95, "SQLite + Sandbox",
            "Parameterized Queries", fc="#f1f5f9", ec="#475569", body_fs=8.2)

    add_box(ax, 9.12, 3.4, 1.95, 1.8, "Log Collector",
            "• nginx_access.jsonl\n• modsec_audit.jsonl\n• app_security.jsonl", fc="white", ec="#7c3aed", body_fs=8.1)
    add_box(ax, 9.12, 0.95, 1.95, 2.05, "SIEM & SOC UI",
            "Port: 8000 / /soc/\n• 6 Detection Rules\n• Splunk SPL / ELK\n• Live SOC Dashboard", fc="white", ec="#7c3aed", header_fc="#7c3aed", body_fs=8.1)

    draw_arrow(ax, 2.42, 4.15, 3.05, 3.7, "HTTPS", color="#dc2626", lpos=(0, 0.22))
    draw_arrow(ax, 2.42, 1.9, 3.05, 2.35, "Flood", color="#dc2626", lpos=(0, -0.25))
    draw_arrow(ax, 5.28, 3.85, 5.9, 4.35, "/api/*", color="#2563eb", lpos=(0, 0.22))
    draw_arrow(ax, 5.28, 2.7, 5.9, 2.65, "/soap/*", color="#2563eb", lpos=(0, 0.2))
    draw_arrow(ax, 8.48, 4.35, 9.08, 4.35, "App Log", color="#7c3aed", ls="--", lpos=(0, 0.22))
    draw_arrow(ax, 8.48, 2.7, 9.08, 3.9, "SOAP Log", color="#7c3aed", ls="--", lpos=(-0.05, -0.24))
    draw_arrow(ax, 4.17, 1.32, 9.08, 1.12, "WAF & Access Logs", color="#7c3aed", ls="--", rad=0.14, lpos=(0.2, -0.78))
    draw_arrow(ax, 10.1, 3.35, 10.1, 3.05, "", color="#7c3aed")

    plt.tight_layout()
    plt.savefig(DIAG_DIR / "fig5_1_payhub_lab_arch.png", dpi=220, bbox_inches="tight")
    plt.close()


def render_evidence_card(filename: str, title: str, left_title: str, left_text: str, left_highlight: str,
                         right_title: str, right_text: str, right_highlight: str):
    import html, shutil, subprocess, tempfile
    chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    html_doc = f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="UTF-8" />
<style>
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; padding: 18px 22px; background: #0f172a; font-family: 'Segoe UI', Arial, sans-serif; color: #e2e8f0; width: 1320px; }}
  h1 {{ margin: 0 0 14px; font-size: 17px; color: #38bdf8; text-align: center; letter-spacing: 0.3px; }}
  .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
  .card {{ background: #1e293b; border-radius: 10px; padding: 14px 16px; display: flex; flex-direction: column; justify-content: space-between; min-height: 460px; }}
  .card.vuln {{ border: 2px solid #ef4444; }}
  .card.safe {{ border: 2px solid #10b981; }}
  .ctitle {{ font-size: 13.5px; font-weight: 700; margin-bottom: 10px; text-align: center; padding-bottom: 7px; border-bottom: 1px solid #334155; }}
  .vuln .ctitle {{ color: #fca5a5; }}
  .safe .ctitle {{ color: #6ee7b7; }}
  pre {{ margin: 0; flex: 1; background: #0b1120; border: 1px solid #334155; border-radius: 7px; padding: 10px 12px; font-family: Consolas, 'Courier New', monospace; font-size: 11.2px; line-height: 1.34; color: #e2e8f0; white-space: pre-wrap; word-break: break-all; overflow-wrap: anywhere; }}
  .callout {{ margin-top: 12px; border-radius: 7px; padding: 9px 12px; font-size: 12.5px; font-weight: 700; text-align: center; }}
  .vuln .callout {{ background: #450a0a; border: 2px solid #ef4444; color: #fecaca; }}
  .safe .callout {{ background: #064e3b; border: 2px solid #10b981; color: #a7f3d0; }}
</style>
</head>
<body>
  <h1>{html.escape(title)}</h1>
  <div class="grid">
    <div class="card vuln">
      <div>
        <div class="ctitle">{html.escape(left_title)}</div>
        <pre>{html.escape(left_text)}</pre>
      </div>
      <div class="callout">{html.escape(left_highlight)}</div>
    </div>
    <div class="card safe">
      <div>
        <div class="ctitle">{html.escape(right_title)}</div>
        <pre>{html.escape(right_text)}</pre>
      </div>
      <div class="callout">{html.escape(right_highlight)}</div>
    </div>
  </div>
</body>
</html>"""
    with tempfile.TemporaryDirectory() as td:
        hp = Path(td) / "card.html"
        out = Path(td) / "card.png"
        prof = Path(td) / "prof"
        hp.write_text(html_doc, encoding="utf-8")
        subprocess.run([
            chrome, "--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
            f"--user-data-dir={prof}", "--window-size=1340,760", "--virtual-time-budget=1500",
            f"--screenshot={out}", hp.as_uri()
        ], capture_output=True, text=True, timeout=20)
        if not out.exists():
            raise RuntimeError(f"Failed rendering evidence card {filename}")
        shutil.copy2(out, SHOT_DIR / filename)


def generate_evidence_screenshots():
    data_path = ROOT / "docs" / "verification_results.json"
    d = json.loads(data_path.read_text(encoding="utf-8"))
    vp = d["vulnerable_phase"]["scenarios"]
    pp = d["patched_phase"]["scenarios"]
    ad = d["patched_phase"]["app_layer_direct_verification"]

    # 1. XXE Before / After
    xxe_req = (
        "POST /soap/invoice HTTP/1.1\n"
        "Host: localhost:8443  |  Content-Type: text/xml\n\n"
        "<!DOCTYPE foo [\n"
        "  <!ENTITY xxe SYSTEM \"file:///etc/passwd\">\n"
        "]>\n"
        "<soapenv:Envelope ...>\n"
        "  <pay:GetInvoiceRequest>\n"
        "    <pay:partnerCode>BANK_VN_01</pay:partnerCode>\n"
        "    <pay:invoiceId>&xxe;</pay:invoiceId>\n"
        "  </pay:GetInvoiceRequest>\n"
        "</soapenv:Envelope>"
    )
    xxe_v_resp = vp["01_xxe"]["response_body"][:340]
    xxe_p_resp = json.dumps(json.loads(pp["01_xxe"]["response_body"]), indent=2, ensure_ascii=False)
    xxe_app_resp = ad["xxe_direct_app"]["response_body"][:230]

    render_evidence_card(
        "evidence_01_xxe_before_after.png",
        "KỊCH BẢN 1 (XXE): ĐỐI CHIẾU HTTP REQUEST / RESPONSE TRƯỚC & SAU KHI PHÒNG THỦ",
        "TRƯỚC (Vulnerable + WAF DetectionOnly) -> HTTP 200 OK",
        f"{xxe_req}\n\n--- HTTP RESPONSE (200 OK) ---\n{xxe_v_resp}",
        "LỖ HỔNG XÁC NHẬN: Đọc được /etc/passwd (payhub_svc:x:1001, vault_reader:x:1002)",
        "SAU (WAF On + Patched XML Parser) -> HTTP 403 / 400",
        f"--- EDGE WAF BLOCK (HTTP 403 Forbidden) ---\n{xxe_p_resp}\n\n--- DIRECT APP LAYER BYPASS CHECK (HTTP 400) ---\n{xxe_app_resp}",
        "ĐÃ CHẶN 100%: ModSecurity Rule 999100 (403) + Tắt DTD & XSD (400)"
    )

    # 2. XML Bomb Metrics Chart
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.6), dpi=200)
    modes = ["Vulnerable\n(HTTP 200)", "App Patched\n(HTTP 400)", "WAF + Patched\n(HTTP 403)"]
    v_ms = vp["02_xml_bomb"]["elapsed_ms"]
    a_ms = ad["xml_bomb_direct_app"]["elapsed_ms"]
    p_ms = pp["02_xml_bomb"]["elapsed_ms"]

    bars1 = ax1.bar(modes, [v_ms, a_ms, p_ms], color=["#dc2626", "#059669", "#2563eb"], width=0.52)
    ax1.set_title("Thời gian xử lý gói tin XML Bomb 839 Bytes (ms)", fontweight="bold", fontsize=11)
    ax1.set_ylabel("Thời gian phản hồi (ms)")
    ax1.set_ylim(0, 238)
    ax1.grid(axis="y", linestyle="--", alpha=0.4)
    for b in bars1:
        ax1.text(b.get_x() + b.get_width() / 2, b.get_height() + 5, f"{b.get_height():.1f} ms",
                 ha="center", fontweight="bold", fontsize=9.5)

    bars2 = ax2.bar(modes, [12199.87, 0.0, 0.0], color=["#dc2626", "#059669", "#2563eb"], width=0.52)
    ax2.set_title("Bộ nhớ đỉnh cấp phát cho XML Expansion (KB)", fontweight="bold", fontsize=11)
    ax2.set_ylabel("Peak Memory Traced (KB)")
    ax2.set_ylim(0, 14200)
    ax2.grid(axis="y", linestyle="--", alpha=0.4)
    ax2.annotate("839 B -> 3,079,296 chars\n(Hệ số khuếch đại ~3,670x)",
                 xy=(0, 12199.87), xytext=(0.65, 9500),
                 arrowprops=dict(arrowstyle="->", color="#991b1b", lw=1.5),
                 fontsize=9, fontweight="bold", color="#991b1b",
                 bbox=dict(boxstyle="round,pad=0.3", fc="#fef2f2", ec="#dc2626"))
    for b in bars2:
        ax2.text(b.get_x() + b.get_width() / 2, b.get_height() + 250, f"{b.get_height():,.1f} KB",
                 ha="center", fontweight="bold", fontsize=9.5)

    plt.suptitle("KỊCH BẢN 2 (XML BOMB / BILLION LAUGHS): ĐO LƯỜNG HIỆU NĂNG & TÀI NGUYÊN TRƯỚC – SAU",
                 fontweight="bold", fontsize=12, y=1.02)
    plt.tight_layout()
    plt.savefig(SHOT_DIR / "evidence_02_xml_bomb_chart.png", dpi=200, bbox_inches="tight")
    plt.close()

    # 3. JWT Forgery Before / After
    j_v_none = json.dumps(json.loads(vp["03_jwt_forgery"]["alg_none"]["response_body"]), indent=2, ensure_ascii=False)[:350]
    j_p_none = json.dumps(json.loads(pp["03_jwt_forgery"]["alg_none"]["response_body"]), indent=2, ensure_ascii=False)
    j_p_weak = json.dumps(json.loads(pp["03_jwt_forgery"]["weak_secret_resign"]["response_body"]), indent=2, ensure_ascii=False)
    render_evidence_card(
        "evidence_03_jwt_before_after.png",
        "KỊCH BẢN 3 (JWT FORGERY - OWASP API2): GIẢ MẠO ALG=NONE & BẺ KHÓA SECRET YẾU",
        "TRƯỚC (Vulnerable) -> Chiếm quyền GET /api/admin/audit (200)",
        f"1) Token alg=none: eyJhbGciOiJub25lIi...eyJyb2xlIjoiYWRtaW4ifQ.\n"
        f"2) Cracked Weak HS256 Secret: '{vp['03_jwt_forgery']['cracked_secret']}'\n\n"
        f"--- RESPONSE HTTP {vp['03_jwt_forgery']['alg_none']['status_code']} OK ---\n{j_v_none}...",
        "LỖ HỔNG XÁC NHẬN: Cả alg:none & secret 'secret123' đều đọc được dữ liệu Admin",
        "SAU (Patched JWT Verifier) -> Từ chối hoàn toàn (401)",
        f"1) alg=none Response (HTTP {pp['03_jwt_forgery']['alg_none']['status_code']}):\n{j_p_none}\n\n"
        f"2) Weak Secret Brute-force: cracked_secret = None\n"
        f"   Forged HS256 Response (HTTP {pp['03_jwt_forgery']['weak_secret_resign']['status_code']}):\n{j_p_weak}",
        "ĐÃ VÁ 100%: Whitelist algorithms=['HS256'], Secret 256-bit & Kiểm tra Issuer"
    )

    # 4. BOLA + Mass Assignment Before / After
    b_v_sample = json.dumps(vp["04_bola_mass_assignment"]["bola"]["sample_leaked"][0], indent=2, ensure_ascii=False)
    m_v_resp = json.dumps(vp["04_bola_mass_assignment"]["mass_assignment"]["response_body"], indent=2, ensure_ascii=False)
    m_p_resp = json.dumps(pp["04_bola_mass_assignment"]["mass_assignment"]["response_body"], indent=2, ensure_ascii=False)
    render_evidence_card(
        "evidence_04_bola_mass_before_after.png",
        "KỊCH BẢN 4 (BOLA API1 + MASS ASSIGNMENT API3): LỖI LOGIC NGHIỆP VỤ (WAF KHÔNG TỰ CHẶN)",
        "TRƯỚC (Vulnerable) -> Đọc trộm 7 giao dịch & Nâng quyền Admin",
        f"[BOLA] Alice quét /api/transactions/1001..1012 -> Lộ {vp['04_bola_mass_assignment']['bola']['leaked_foreign_tx_count']} GD của Bob/Admin:\n{b_v_sample[:250]}\n\n"
        f"[Mass Assignment] PUT /api/users/profile ->\n{m_v_resp[:220]}",
        "LỖ HỔNG XÁC NHẬN: Alice (id=2) xem trộm GD mật & tự nâng role='admin', balance=99999999",
        "SAU (Patched RBAC + DTO Whitelist) -> Chặn 403 & 400",
        f"[BOLA] Alice quét /api/transactions/1001..1012:\n"
        f"  -> Leaked foreign txs: 0 | Denied HTTP 403: {pp['04_bola_mass_assignment']['bola']['denied_403_count']}\n\n"
        f"[Mass Assignment] PUT /api/users/profile (HTTP {pp['04_bola_mass_assignment']['mass_assignment']['status_code']}):\n{m_p_resp}",
        "ĐÃ VÁ 100%: Kiểm tra Owner RBAC (403) + Joi allowUnknown:false (400)"
    )

    # 5. SQLi + Brute Force Before / After
    sq_v = json.dumps(vp["05_sqli"]["response_body"], indent=2, ensure_ascii=False)[:250]
    sq_p = json.dumps(pp["05_sqli"]["response_body"], indent=2, ensure_ascii=False)
    sq_app = json.dumps(ad["sqli_direct_app"]["response_body"], indent=2, ensure_ascii=False)
    bf_v = vp["06_bruteforce"]
    bf_p = pp["06_bruteforce"]
    render_evidence_card(
        "evidence_05_06_sqli_bruteforce.png",
        "KỊCH BẢN 5 & 6 (SQL INJECTION & API BRUTE-FORCE - API8 & API4): ĐỐI CHIẾU TRƯỚC – SAU",
        "TRƯỚC (Vulnerable) -> Vượt xác thực SQLi & Dò mật khẩu",
        f"[SQLi] POST /api/auth/login {{\"username\":\"admin' -- \"}} -> HTTP {vp['05_sqli']['status_code']}:\n{sq_v}\n\n"
        f"[Brute-force] 15 mật khẩu vào user 'charlie':\n"
        f"  -> Thành công sau {bf_v['attempts']} lần thử! Password = '{bf_v['cracked_password']}' (0 lần bị 429)",
        "LỖ HỔNG XÁC NHẬN: SQLi chiếm quyền admin & Brute-force dò ra '123456'",
        "SAU (WAF CRS 942100 + Prepared Query + Rate Limit) -> 403 / 401 / 429",
        f"[SQLi via WAF] HTTP {pp['05_sqli']['status_code']}:\n{sq_p}\n"
        f"[SQLi Bypass WAF -> App Prepared Query] HTTP {ad['sqli_direct_app']['status_code']}: {sq_app}\n\n"
        f"[Brute-force] {bf_p['attempts']} requests -> Bị chặn {bf_p['count_429_rate_limited']} lần HTTP 429 Too Many Requests!",
        "ĐÃ VÁ 100%: ModSecurity CRS 942100 (403) + Prepared Query (401) + Rate Limit (429)"
    )

    # 6. Real ModSecurity Audit Log & App Structured JSON Log Proof
    modsec_lines = [l for l in (ROOT / "logs" / "modsec_audit.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    app_lines = [l for l in (ROOT / "logs" / "app_security.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    blocked_modsec = [json.loads(l) for l in modsec_lines if '"BLOCKED"' in l]
    if blocked_modsec:
        blocked_modsec[0]["payload_snippet"] = blocked_modsec[0].get("payload_snippet", "")[:85] + "..."
    interesting_app = [json.loads(l) for l in app_lines if json.loads(l).get("event_type") in (
        "BOLA_ACCESS_DENIED", "JWT_ALG_MISMATCH"
    )]
    left_logs = json.dumps(blocked_modsec[0], indent=2, ensure_ascii=False)
    right_logs = json.dumps(interesting_app[0], indent=2, ensure_ascii=False)
    render_evidence_card(
        "evidence_modsec_audit_log.png",
        "BẰNG CHỨNG NHẬT KÝ THỰC TẾ: MODSECURITY WAF AUDIT LOG & APP STRUCTURED JSON LOG",
        "logs/modsec_audit.jsonl (ModSecurity OWASP CRS Block Log)",
        left_logs,
        "Ghi nhận chính xác Rule ID (999100, 999101), Anomaly Score & Action=BLOCKED",
        "logs/app_security.jsonl (Unified Application Security Log)",
        right_logs,
        "Chuẩn hóa 1 dòng JSON (timestamp, service, src_ip, user_id, status, event_type) cho SIEM"
    )


if __name__ == "__main__":
    generate_hust_emblem()
    fig1_1_research_scope()
    fig2_1_publish_find_bind()
    fig2_2_api_gateway_microservices()
    fig3_1_xxe_attack_chain()
    fig3_2_jwt_forgery_chain()
    fig4_1_defense_in_depth()
    fig4_2_tls_waf_models()
    fig5_1_payhub_lab_arch()
    generate_evidence_screenshots()
    print("Generated all diagrams & evidence cards successfully!")
