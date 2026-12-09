from pathlib import Path
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import parse_xml
from docx.oxml.ns import nsdecls
from docx.shared import Cm, Pt, RGBColor

from report_styles import add_body, add_chapter_title, add_h2, add_table, add_toc_field

ROOT = Path(__file__).resolve().parent.parent
DIAG_DIR = ROOT / "docs" / "diagrams"


def build_front_matter(doc):
    # ==========================================================================
    # TRANG 1: TRANG BÌA (THEO MẪU NHÓM 18 - HUST SoICT)
    # ==========================================================================
    for line_text, sz, bold in [
        ("ĐẠI HỌC BÁCH KHOA HÀ NỘI", 14.5, True),
        ("TRƯỜNG CÔNG NGHỆ THÔNG TIN VÀ TRUYỀN THÔNG", 14.5, True),
        ("--------------------------------------------", 13, False),
    ]:
        p = doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(4)
        r = p.add_run(line_text)
        r.font.name = "Times New Roman"
        r.font.size = Pt(sz)
        r.font.bold = bold

    p_logo = doc.add_paragraph()
    p_logo.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_logo.paragraph_format.space_before = Pt(8)
    p_logo.paragraph_format.space_after = Pt(10)
    p_logo.add_run().add_picture(str(DIAG_DIR / "hust_logo.png"), width=Cm(2.7))

    p_title = doc.add_paragraph()
    p_title.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_title.paragraph_format.space_after = Pt(10)
    rt = p_title.add_run("BÁO CÁO TIỂU LUẬN")
    rt.font.name = "Times New Roman"
    rt.font.size = Pt(21)
    rt.font.bold = True

    p_dt = doc.add_paragraph()
    p_dt.paragraph_format.left_indent = Cm(1.0)
    p_dt.paragraph_format.space_after = Pt(4)
    rdt = p_dt.add_run("Đề tài:")
    rdt.font.name = "Times New Roman"
    rdt.font.size = Pt(13.5)
    rdt.font.italic = True
    rdt.font.underline = True

    p_topic = doc.add_paragraph()
    p_topic.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_topic.paragraph_format.space_after = Pt(12)
    rtop = p_topic.add_run(
        "Web Service: An toàn, bảo mật, phòng thủ nhiều lớp\nvà giám sát tấn công hiện đại"
    )
    rtop.font.name = "Times New Roman"
    rtop.font.size = Pt(15.5)
    rtop.font.bold = True

    meta_lines = [
        ("Giáo viên hướng dẫn: ", "[Điền họ tên Giảng viên hướng dẫn]"),
        ("Học phần: ", "An ninh mạng (Network Security)"),
        ("Quy mô thực hiện: ", "Nhóm 04 thành viên (Mô hình Red Team – Blue Team – SOC)"),
        ("Hệ thống thực nghiệm: ", "PayHub Lab (SOAP/XML, RESTful API, ModSecurity WAF & SIEM)"),
    ]
    for k, v in meta_lines:
        pm = doc.add_paragraph()
        pm.paragraph_format.left_indent = Cm(1.8)
        pm.paragraph_format.space_after = Pt(2)
        rk = pm.add_run(k)
        rk.font.name = "Times New Roman"
        rk.font.size = Pt(12.5)
        rk.font.bold = True
        rv = pm.add_run(v)
        rv.font.name = "Times New Roman"
        rv.font.size = Pt(12.5)

    sp = doc.add_paragraph()
    sp.paragraph_format.space_after = Pt(4)

    # Bảng 4 thành viên theo bố cục Trang bìa Nhóm 18
    tbl = doc.add_table(rows=5, cols=3)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    tbl.style = "Table Grid"
    headers = ["Vai trò phụ trách", "Họ và tên sinh viên", "Mã số sinh viên"]
    widths = [Cm(5.2), Cm(6.2), Cm(3.6)]
    for j, h in enumerate(headers):
        c = tbl.rows[0].cells[j]
        c.width = widths[j]
        c._tc.get_or_add_tcPr().append(parse_xml(f'<w:shd {nsdecls("w")} w:fill="F1F5F9"/>'))
        p = c.paragraphs[0]
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        p.paragraph_format.space_after = Pt(2)
        r = p.add_run(h)
        r.font.name = "Times New Roman"
        r.font.size = Pt(11.5)
        r.font.bold = True

    members_cover = [
        ("Thành viên 1 (Nhóm trưởng)", "[Họ và tên Thành viên 1]", "[MSSV 1]"),
        ("Thành viên 2 (REST & OWASP)", "[Họ và tên Thành viên 2]", "[MSSV 2]"),
        ("Thành viên 3 (WAF & Docker)", "[Họ và tên Thành viên 3]", "[MSSV 3]"),
        ("Thành viên 4 (SIEM & QA)", "[Họ và tên Thành viên 4]", "[MSSV 4]"),
    ]
    for i, (role, name, mssv) in enumerate(members_cover, start=1):
        for j, val in enumerate([role, name, mssv]):
            c = tbl.rows[i].cells[j]
            c.width = widths[j]
            c.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            p = c.paragraphs[0]
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER if j == 2 else WD_ALIGN_PARAGRAPH.LEFT
            p.paragraph_format.space_after = Pt(2)
            r = p.add_run(val)
            r.font.name = "Times New Roman"
            r.font.size = Pt(11.5)

    p_loc = doc.add_paragraph()
    p_loc.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_loc.paragraph_format.space_before = Pt(14)
    p_loc.paragraph_format.space_after = Pt(0)
    rloc = p_loc.add_run("Hà Nội, tháng 11 năm 2026")
    rloc.font.name = "Times New Roman"
    rloc.font.size = Pt(13)
    rloc.font.italic = True

    # ==========================================================================
    # TRANG 2: LỜI CẢM ƠN
    # ==========================================================================
    doc.add_page_break()
    p_thanks_h = doc.add_paragraph()
    p_thanks_h.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_thanks_h.paragraph_format.space_after = Pt(16)
    rtk = p_thanks_h.add_run("LỜI CẢM ƠN")
    rtk.font.name = "Times New Roman"
    rtk.font.size = Pt(16)
    rtk.font.bold = True

    add_body(
        doc,
        "Lời đầu tiên, nhóm chúng em xin bày tỏ lòng biết ơn chân thành và sâu sắc tới Giảng viên hướng dẫn môn học An ninh mạng – Trường Công nghệ Thông tin và Truyền thông (SoICT), Đại học Bách khoa Hà Nội, người đã truyền đạt những kiến thức nền tảng vững chắc, định hướng phương pháp nghiên cứu khoa học và đưa ra nhiều gợi ý chuyên môn quý báu giúp nhóm hoàn thành tiểu luận với đề tài “Web Service: An toàn, bảo mật, phòng thủ nhiều lớp và giám sát tấn công hiện đại”."
    )
    add_body(
        doc,
        "Nhóm cũng xin trân trọng ghi nhận nguồn tài liệu tham khảo giá trị từ bài nghiên cứu của Nhóm 18 khóa trước về chủ đề bảo mật Web Service. Trên nền tảng kế thừa những điểm mạnh của bài mẫu, nhóm đã mở rộng phạm vi sang các chuẩn API hiện đại (GraphQL, gRPC), chuẩn hóa phân loại rủi ro theo OWASP API Security Top 10 (2023), đồng thời tự thiết kế và triển khai hoàn chỉnh hệ thống Lab PayHub tích hợp phòng thủ nhiều lớp (TLS 1.3, ModSecurity WAF, Rate Limiting, Secure Coding) và giám sát SOC/SIEM thời gian thực."
    )
    add_body(
        doc,
        "Trong quá trình nghiên cứu và triển khai thực nghiệm, mặc dù cả bốn thành viên đã nỗ lực kiểm thử chéo kỹ lưỡng, báo cáo chắc chắn khó tránh khỏi những thiếu sót nhất định. Chúng em rất mong nhận được những ý kiến đóng góp, nhận xét và chỉ bảo từ Thầy/Cô để đề tài được hoàn thiện hơn nữa, làm hành trang vững chắc cho các đồ án chuyên ngành và công việc thực tế sau này."
    )
    p_end_t = doc.add_paragraph()
    p_end_t.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    p_end_t.paragraph_format.space_before = Pt(12)
    ret = p_end_t.add_run("Nhóm thực hiện xin trân trọng cảm ơn!")
    ret.font.name = "Times New Roman"
    ret.font.size = Pt(13)
    ret.font.italic = True

    # ==========================================================================
    # TRANG 3: MỤC LỤC
    # ==========================================================================
    doc.add_page_break()
    p_toc_h = doc.add_paragraph()
    p_toc_h.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_toc_h.paragraph_format.space_after = Pt(12)
    rtoc = p_toc_h.add_run("MỤC LỤC")
    rtoc.font.name = "Times New Roman"
    rtoc.font.size = Pt(16)
    rtoc.font.bold = True

    add_toc_field(doc)

    # ==========================================================================
    # TRANG 4: PHÂN CHIA CÔNG VIỆC & MA TRẬN RACI
    # ==========================================================================
    doc.add_page_break()
    p_pc = doc.add_paragraph()
    p_pc.alignment = WD_ALIGN_PARAGRAPH.CENTER
    p_pc.paragraph_format.space_after = Pt(12)
    rpc = p_pc.add_run("PHÂN CHIA CÔNG VIỆC VÀ TRÁCH NHIỆM NHÓM")
    rpc.font.name = "Times New Roman"
    rpc.font.size = Pt(15.5)
    rpc.font.bold = True

    add_body(
        doc,
        "Để đảm bảo cân bằng khối lượng công việc (25% mỗi thành viên) và bảo đảm mọi thành viên đều nắm vững cả lý thuyết lẫn kỹ thuật thực hành khi bảo vệ tiểu luận, nhóm áp dụng mô hình phân công theo lớp kiến trúc kết hợp kiểm thử chéo Red Team – Blue Team – SOC.",
        indent=False,
    )

    add_table(
        doc,
        ["Thành viên & Vai trò", "Nhánh Git", "Nhiệm vụ lý thuyết & thực nghiệm", "Tiêu chí hoàn thành (DoD)"],
        [
            [
                "Thành viên 1 (Nhóm trưởng)\nKiến trúc & Bảo mật SOAP/XML",
                "feat/soap-service",
                "• Viết Chương 1, Chương 2 (SOA, SOAP, GraphQL, gRPC), Chương 3 & 4 phần SOAP.\n• Xây dựng container soap-xml-service (Vulnerable & Patched), file WSDL/XSD.\n• Tạo kịch bản khai thác XXE & XML Bomb; điều phối merge nhánh main.",
                "• Chạy thành công XXE & XML Bomb trên bản lỗi.\n• Bản vá chặn 100% nhờ tắt DTD + XSD Validation.\n• Báo cáo khớp số chương 100%.",
            ],
            [
                "Thành viên 2\nRESTful API, OWASP & Xác thực",
                "feat/rest-api",
                "• Viết Chương 2 (REST/OpenAPI), Chương 3 (OWASP API Top 10, JWT, BOLA, Mass Assignment, SQLi), Chương 4 (OAuth 2.0/JWT, DTO).\n• Xây dựng rest-api-service (Node.js/Express + SQLite + Swagger UI) & bộ script khai thác.",
                "• Swagger UI đầy đủ; tái lập thành công 4 kịch bản REST trên bản lỗi.\n• Bản vá chặn hoàn toàn; ghi log JSON chuẩn.",
            ],
            [
                "Thành viên 3\nPhòng thủ biên (Docker, WAF, TLS)",
                "feat/edge-waf-docker",
                "• Viết Chương 4 (Defense-in-Depth, TLS 1.3, API Gateway, ModSecurity OWASP CRS, Rate Limiting).\n• Xây dựng docker-compose.yml (tách 3 mạng dmz_net, internal_net, monitor_net), HTTPS Reverse Proxy & Rate Limit.",
                "• Hệ thống khởi chạy mượt với 1 lệnh; Backend cô lập.\n• WAF trả 403 với SQLi/XXE; Rate Limit trả 429 khi Brute-force.",
            ],
            [
                "Thành viên 4\nGiám sát SIEM/SOC & QA",
                "feat/siem-monitoring",
                "• Viết Chương 4 (Structured Logging, SIEM, Incident Response) và Chương 5 (Tổng hợp Ma trận Trước – Sau).\n• Dựng SIEM Server (Splunk/ELK + Local SOC), cấu hình 3 nguồn log, 6 Detection Rules & Dashboard.\n• Kiểm thử chéo QA & chụp bằng chứng.",
                "• SIEM nhận đủ 100% log thời gian thực.\n• Nổ đủ 6 loại cảnh báo tương ứng 6 kịch bản.\n• Đầy đủ cặp ảnh Before/After.",
            ],
        ],
        col_widths_cm=[3.4, 2.7, 5.7, 4.0],
        caption="Bảng 0.1. Bảng phân công nhiệm vụ chi tiết 4 thành viên",
    )

    add_table(
        doc,
        ["Hạng mục công việc / Milestone", "TV1 (Lead)", "TV2 (REST)", "TV3 (WAF)", "TV4 (SIEM)"],
        [
            ["1. Chốt đề cương, nghiệp vụ PayHub & chuẩn hóa Git Repo", "A / R", "R", "R", "R"],
            ["2. Nghiên cứu SOA, SOAP, GraphQL, gRPC & WS-Security", "A / R", "C", "I", "I"],
            ["3. Nghiên cứu RESTful, OWASP API Top 10 & OAuth/JWT", "C", "A / R", "I", "I"],
            ["4. Xây dựng SOAP Service + Demo XXE & XML Bomb", "A / R", "I", "C", "C"],
            ["5. Xây dựng REST API + Demo JWT, BOLA, Mass Assign, SQLi", "I", "A / R", "C", "C"],
            ["6. Đóng gói Docker Compose, TLS, Rate Limit & ModSecurity WAF", "C", "C", "A / R", "C"],
            ["7. Thiết lập SIEM, Pipeline Log, SPL Rules & SOC Dashboard", "I", "C", "C", "A / R"],
            ["8. Diễn tập Red vs. Blue, đo đạc số liệu & Ma trận kết quả", "C", "R", "R", "A / R"],
            ["9. Tổng hợp Báo cáo Word, rà soát QA & hoàn thiện tài liệu", "A / R", "R", "R", "R"],
        ],
        col_widths_cm=[7.8, 2.0, 2.0, 2.0, 2.0],
        caption="Bảng 0.2. Ma trận phân quyền trách nhiệm RACI (R: Thực hiện, A: Duyệt cuối, C: Tham vấn, I: Theo dõi)",
    )
