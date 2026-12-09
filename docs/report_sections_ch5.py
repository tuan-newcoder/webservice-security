import json
from pathlib import Path
from report_styles import (
    add_body,
    add_bullet,
    add_callout_box,
    add_chapter_title,
    add_code_block,
    add_figure,
    add_h2,
    add_h3,
    add_table,
)

ROOT = Path(__file__).resolve().parent.parent
DIAG_DIR = ROOT / "docs" / "diagrams"
SHOT_DIR = ROOT / "docs" / "screenshots"


def build_chapter_5(doc):
    results = json.loads((ROOT / "docs" / "verification_results.json").read_text(encoding="utf-8"))
    vp = results["vulnerable_phase"]["scenarios"]
    pp = results["patched_phase"]["scenarios"]
    ad = results["patched_phase"]["app_layer_direct_verification"]
    siem_kpis = results["patched_phase"]["siem_snapshot"]["kpis"]
    siem_rules = results["patched_phase"]["siem_snapshot"]["rule_counts"]

    add_chapter_title(doc, "CHƯƠNG 5: TRIỂN KHAI THỰC NGHIỆM VÀ ĐÁNH GIÁ KẾT QUẢ")

    add_h2(doc, "5.1. Kịch bản nghiệp vụ hệ thống PayHub và kiến trúc Lab thực nghiệm")
    add_body(
        doc,
        "Để mô phỏng sát thực tế doanh nghiệp tài chính – thương mại điện tử nơi cả dịch vụ truyền thống lẫn API hiện đại cùng tồn tại, nhóm xây dựng hệ thống PayHub E-Wallet & Partner Gateway gồm hai dịch vụ lõi ẩn sau lớp cổng biên HTTPS duy nhất:"
    )
    add_bullet(doc, "RESTful Core API (PayHub Core – Port nội bộ 3000): ", "Phát triển trên Node.js 24 + Express + SQLite, phục vụ người dùng cuối thực hiện đăng nhập (cấp JWT), xem/cập nhật hồ sơ cá nhân, tra cứu/chuyển tiền nội bộ và truy xuất nhật ký quản trị, đi kèm tài liệu tương tác OpenAPI 3.0 (Swagger UI) tại /api-docs.")
    add_bullet(doc, "SOAP/XML Partner Gateway (Port nội bộ 3001): ", "Phát triển trên Python Flask + lxml kèm tệp hợp đồng WSDL (payhub-partner.wsdl) và XSD Schema (payhub-partner.xsd), tiếp nhận thông điệp SOAP Envelope tại /soap/invoice để tra cứu hóa đơn (GetInvoice), đối soát giao dịch (VerifyTransaction) và nhập báo cáo đối tác (ImportReport). Tệp mục tiêu kiểm thử XXE được cô lập hoàn toàn trong thư mục sandbox_secrets/ nội bộ của lab.")
    add_bullet(doc, "Edge Gateway & ModSecurity WAF (Port 8443 HTTPS / 8080 HTTP): ", "Điểm vào duy nhất hỗ trợ chứng chỉ số X.509 (TLS 1.2/1.3, header HSTS), chuyển hướng HTTP->HTTPS 301, Rate Limiting theo IP, giới hạn kích thước thân gói (64 KB cho SOAP), tập luật ModSecurity OWASP CRS (999100/999101 cho XXE, 942100 cho SQLi, 941100 cho XSS) và xuất log JSON.")
    add_bullet(doc, "Hệ thống SIEM & SOC Monitoring (Port 8000 / /soc/): ", "Thu thập đồng thời 3 luồng nhật ký (nginx_access.jsonl, modsec_audit.jsonl, app_security.jsonl), thực thi 6 Detection Rules tương quan thời gian thực và hiển thị trực quan trên Dashboard SOC (kèm bộ cấu hình chuẩn Splunk SPL và ELK Filebeat/Logstash cho Docker Compose).")

    add_body(
        doc,
        "Hệ thống được thiết kế theo kiến trúc Dual-Runtime: vừa đóng gói sẵn file docker-compose.yml tách 3 vùng mạng cô lập (dmz_net, internal_net với internal: true, monitor_net), vừa hỗ trợ chạy trực tiếp qua Local Lightweight Runtime trên máy chủ Windows/Linux (< 50 MB) với biến môi trường SECURITY_MODE=vulnerable|patched và WAF_MODE=DetectionOnly|On. Điều này giúp tái lập 100% kết quả kiểm thử đối chứng Trước – Sau chỉ bằng một câu lệnh."
    )

    add_figure(
        doc,
        DIAG_DIR / "fig5_1_payhub_lab_arch.png",
        "Hình 5.1. Sơ đồ kiến trúc mạng hệ thống Lab thực nghiệm PayHub (Docker Compose & Local Dual-Runtime)",
        width_cm=15.5,
    )

    add_table(
        doc,
        ["Dịch vụ", "Endpoint & Method", "Chức năng nghiệp vụ", "Lỗ hổng ở chế độ Vulnerable", "Biện pháp bảo vệ ở chế độ Patched"],
        [
            ["SOAP/XML", "POST /soap/invoice", "Tra cứu hóa đơn & đối soát chứng từ đối tác", "Bật DTD/External Entity (XXE) & cho phép mở rộng đệ quy (XML Bomb).", "WAF Rule 999100/999101 (403) + Tắt DTD (resolve_entities=False) + XSD Schema (400)."],
            ["REST API", "POST /api/auth/login", "Đăng nhập & cấp JWT Access Token", "Nối chuỗi SQL (SQLi), secret yếu 'secret123', không giới hạn tần suất.", "WAF CRS 942100 (403) + Prepared Query + Rate Limit (429) + Account Lockout (423)."],
            ["REST API", "GET /api/transactions/:id", "Xem chi tiết giao dịch theo ID/UUID", "BOLA/IDOR (API1): Không kiểm tra quyền sở hữu owner_id.", "Kiểm tra chặt owner_id === req.user.id || role==='admin' (403) + hỗ trợ UUID."],
            ["REST API", "PUT /api/users/profile", "Cập nhật hồ sơ cá nhân", "Mass Assignment (API3): Ghi trực tiếp role/balance từ req.body.", "Joi DTO Whitelist (allowUnknown: false) chỉ cho full_name, email, phone (400)."],
            ["REST API", "GET /api/admin/audit", "Truy xuất danh sách tài khoản quản trị", "Chấp nhận JWT header alg:none và secret yếu 'secret123' (API2).", "Whitelist algorithms:['HS256'], Secret >=256-bit, check iss/exp/jti & DB role (401/403)."],
        ],
        col_widths_cm=[2.0, 3.2, 3.0, 3.7, 3.9],
        caption="Bảng 5.1. Danh mục các Endpoint thực nghiệm trên hệ thống PayHub",
    )

    add_figure(
        doc,
        SHOT_DIR / "payhub_portal.png",
        "Hình 5.2a. Giao diện cổng PayHub Core API ở chế độ bảo vệ (SECURITY_MODE=PATCHED)",
        width_cm=14.4,
    )

    add_figure(
        doc,
        SHOT_DIR / "swagger_ui.png",
        "Hình 5.2b. Ảnh chụp giao diện OpenAPI 3.0 (Swagger UI) của PayHub Core RESTful API đang vận hành",
        width_cm=15.0,
    )

    bf_v = results["vulnerable_phase"]["baseline_functional"]
    bf_p = results["patched_phase"]["baseline_functional"]
    add_table(
        doc,
        ["Tác vụ nghiệp vụ hợp lệ (Baseline)", "Giao thức / Endpoint", "Vulnerable Mode", "Patched + WAF Mode", "Kết luận"],
        [
            ["Tra cứu hóa đơn hợp lệ INV-2026-001", "SOAP POST /soap/invoice", f"HTTP {bf_v['soap_valid_status']} OK", f"HTTP {bf_p['soap_valid_status']} OK", "Hoạt động bình thường"],
            ["Đăng nhập tài khoản chuẩn 'alice'", "REST POST /api/auth/login", f"HTTP {bf_v['rest_login_status']} OK", f"HTTP {bf_p['rest_login_status']} OK", "Hoạt động bình thường"],
            ["Xem giao dịch của chính mình (id=1001)", "REST GET /api/transactions/1001", f"HTTP {bf_v['rest_own_tx_status']} OK", f"HTTP {bf_p['rest_own_tx_status']} OK", "Không chặn nhầm (0 FP)"],
            ["Cập nhật trường hợp lệ (full_name)", "REST PUT /api/users/profile", f"HTTP {bf_v['rest_profile_status']} OK", f"HTTP {bf_p['rest_profile_status']} OK", "Không chặn nhầm (0 FP)"],
        ],
        col_widths_cm=[4.2, 3.6, 2.5, 2.6, 2.9],
        caption="Bảng 5.1b. Kết quả kiểm thử nghiệp vụ hợp lệ (Baseline) trước và sau khi bật bảo vệ",
    )

    add_h2(doc, "5.2. Thực nghiệm tấn công và vá lỗi SOAP/XML (XXE và XML Bomb)")
    add_h3(doc, "5.2.1. Kịch bản 1: Tấn công XXE đọc tệp nhạy cảm trên SOAP Service")
    add_body(
        doc,
        "Trong chế độ Vulnerable, bộ phân tích cú pháp XML tại services/soap-service/app.py cấu hình resolve_entities=True và load_dtd=True. Khi chạy script exploits/01_xxe_attack.py gửi thông điệp SOAP chèn thực thể <!ENTITY xxe SYSTEM \"file:///etc/passwd\"> tham chiếu qua <pay:invoiceId>&xxe;</pay:invoiceId> qua cổng HTTPS Edge Gateway (lúc này WAF ở chế độ DetectionOnly), máy chủ trả về mã HTTP 200 OK kèm toàn bộ nội dung tệp tài khoản sandbox (root:x:0:0, payhub_svc:x:1001, vault_reader:x:1002)."
    )
    add_body(
        doc,
        "Khi chuyển sang chế độ Patched và bật WAF_MODE=On, yêu cầu độc hại bị chặn ngay tại lớp biên bởi ModSecurity Rule 999100 & 999101 với HTTP 403 Forbidden (anomaly_score=10). Ngay cả khi giả lập tấn công vượt qua WAF gọi trực tiếp cổng nội bộ 3001 (app_layer_direct_verification), hàm kiểm tra của dịch vụ SOAP vẫn từ chối ngay khai báo <!DOCTYPE/<!ENTITY, tắt phân giải thực thể ngoài và áp dụng XSD Schema trả về HTTP 400 (soapenv:Client.SecurityValidation)."
    )

    add_code_block(
        doc,
        "Đoạn mã 5.1. Trích đoạn xử lý XML an toàn tại services/soap-service/app.py (Chế độ Patched)",
        """if has_doctype or has_entity:
    return soap_fault_xml(
        "soapenv:Client.SecurityValidation",
        "Security policy violation: DTD/DOCTYPE and External Entities are disabled.", 400
    )
safe_parser = etree.XMLParser(
    resolve_entities=False, load_dtd=False, no_network=True, huge_tree=False
)
doc = etree.fromstring(raw_bytes, parser=safe_parser)
XSD_SCHEMA.assertValid(doc)"""
    )

    add_code_block(
        doc,
        "Đoạn mã 5.1b. Lược đồ Positive Validation XSD (services/soap-service/payhub-types.xsd)",
        """<xs:element name="GetInvoiceRequest">
  <xs:complexType><xs:sequence>
    <xs:element name="partnerCode">
      <xs:simpleType><xs:restriction base="xs:string">
        <xs:pattern value="[A-Z0-9_-]{3,32}"/>
      </xs:restriction></xs:simpleType>
    </xs:element>
    <xs:element name="invoiceId">
      <xs:simpleType><xs:restriction base="xs:string">
        <xs:pattern value="INV-[0-9]{4}-[0-9]{3,6}"/>
      </xs:restriction></xs:simpleType>
    </xs:element>
  </xs:sequence></xs:complexType>
</xs:element>"""
    )

    add_figure(
        doc,
        SHOT_DIR / "evidence_01_xxe_before_after.png",
        "Hình 5.3. Bằng chứng HTTP Request/Response Kịch bản 1 (XXE) Trước và Sau khi phòng thủ",
        width_cm=15.4,
    )

    add_h3(doc, "5.2.2. Kịch bản 2: Tấn công XML Bomb (Billion Laughs DoS) và đo đạc tài nguyên")
    add_body(
        doc,
        "Ở Kịch bản 2 (exploits/02_xml_bomb.py), nhóm gửi một gói tin SOAP chỉ nặng 839 Bytes chứa 7 tầng thực thể lồng nhau cấp số nhân (6^7 = 279.936 lần lặp chuỗi 'PAYHUB_DOS_'). Trong chế độ Vulnerable sử dụng trình phân tích mặc định chưa giới hạn mở rộng thực thể, gói tin phình to thành 3.079.296 ký tự (hệ số khuếch đại xấp xỉ 3.670 lần), đẩy bộ nhớ đỉnh được theo dõi qua tracemalloc lên mức "
        f"{12199.87:,.2f} KB (~12,2 MB) và kéo dài thời gian xử lý lên {vp['02_xml_bomb']['elapsed_ms']} ms chỉ với một request đơn lẻ."
    )
    add_body(
        doc,
        f"Sau khi kích hoạt phòng thủ, ModSecurity WAF chặn ngay gói tin tại biên trong {pp['02_xml_bomb']['elapsed_ms']} ms với HTTP {pp['02_xml_bomb']['status_code']} (Rule 999100), và khi kiểm thử đi thẳng tới tầng ứng dụng (bỏ qua WAF), lớp bảo vệ XML từ chối ngay trong {ad['xml_bomb_direct_app']['elapsed_ms']} ms với HTTP {ad['xml_bomb_direct_app']['status_code']} và tiêu tốn 0,0 KB bộ nhớ cho mở rộng thực thể."
    )

    add_figure(
        doc,
        SHOT_DIR / "evidence_02_xml_bomb_chart.png",
        "Hình 5.4. Biểu đồ đo lường thời gian phản hồi và bộ nhớ cấp phát Kịch bản 2 (XML Bomb) Trước – Sau",
        width_cm=15.2,
    )

    add_h2(doc, "5.3. Thực nghiệm tấn công và vá lỗi RESTful API (JWT, BOLA, Mass Assignment)")
    add_h3(doc, "5.3.1. Kịch bản 3: Giả mạo JWT (alg:none & Weak Secret) chiếm quyền Admin")
    add_body(
        doc,
        f"Trên phiên bản Vulnerable (exploits/03_jwt_forgery.py), sau khi đăng nhập hợp lệ bằng tài khoản thường 'alice', kẻ tấn công thực hiện thành công cả hai mũi khai thác vào GET /api/admin/audit: (1) Sửa Header JWT thành alg='none' kèm payload role='admin' không chữ ký và nhận được HTTP {vp['03_jwt_forgery']['alg_none']['status_code']} OK đọc toàn bộ bảng người dùng; (2) Dùng script dò từ điển offline trên JWT của Alice và bẻ khóa thành công khóa bí mật yếu '{vp['03_jwt_forgery']['cracked_secret']}', từ đó tự ký lại token HS256 với quyền admin nhận HTTP {vp['03_jwt_forgery']['weak_secret_resign']['status_code']} OK."
    )
    add_body(
        doc,
        f"Khi bật chế độ Patched, máy chủ áp dụng khóa bí mật 256-bit ngẫu nhiên, từ chối mọi thuật toán ngoài danh sách trắng HS256 và đối chiếu trường iss/jti. Cả token alg:none lẫn token giả mạo chữ ký đều bị từ chối với HTTP {pp['03_jwt_forgery']['alg_none']['status_code']} Unauthorized và đồng thời ghi sự kiện JWT_ALG_MISMATCH / JWT_INVALID_SIGNATURE về SIEM."
    )

    add_figure(
        doc,
        SHOT_DIR / "evidence_03_jwt_before_after.png",
        "Hình 5.5. Bằng chứng tấn công giả mạo JWT (alg:none & Weak Secret) Trước và Sau khi vá",
        width_cm=15.4,
    )

    add_h3(doc, "5.3.2. Kịch bản 4: Chuỗi tấn công BOLA (API1) kết hợp Mass Assignment (API3)")
    add_body(
        doc,
        f"Điểm nhấn học thuật quan trọng của Kịch bản 4 (exploits/04_bola_mass_assignment.py) là chứng minh trực tiếp giới hạn của WAF: do cả yêu cầu dò ID giao dịch GET /api/transactions/1001..1012 lẫn yêu cầu PUT /api/users/profile kèm JSON {{\"role\":\"admin\",\"balance\":99999999}} đều sử dụng JWT hợp lệ và hoàn toàn không chứa chữ ký mã độc SQLi/XSS, ModSecurity WAF ở chế độ On vẫn cho phép gói tin đi qua. Trong chế độ Vulnerable, Alice đánh cắp thành công {vp['04_bola_mass_assignment']['bola']['leaked_foreign_tx_count']} giao dịch mật của Bob/Admin và tự nâng quyền lên role='admin', balance=99.999.999 VND."
    )
    add_body(
        doc,
        f"Chỉ khi lớp Secure Coding ở chế độ Patched được kích hoạt (kiểm tra quyền sở hữu RBAC owner_id === req.user.id và lọc đầu vào qua Joi DTO allowUnknown: false), toàn bộ {pp['04_bola_mass_assignment']['bola']['denied_403_count']} truy vấn giao dịch ngoại lai lập tức bị chặn với HTTP 403 Forbidden và yêu cầu Mass Assignment bị từ chối với HTTP {pp['04_bola_mass_assignment']['mass_assignment']['status_code']} Bad Request (trả rõ danh sách forbidden_fields: [\"role\", \"balance\"])."
    )

    add_code_block(
        doc,
        "Đoạn mã 5.2. Cơ chế vá lỗi BOLA và Mass Assignment tại services/rest-service/src/app.js",
        """// 1. RBAC Ownership Check (Chống BOLA / IDOR - OWASP API1)
if (tx.owner_id !== req.user.id && req.user.role !== "admin") {
  writeSecurityLog({ req, status: 403, event_type: "BOLA_ACCESS_DENIED", level: "HIGH", ... });
  return res.status(403).json({ error: "Forbidden: You do not have permission..." });
}

// 2. DTO Whitelist Schema (Chống Mass Assignment - OWASP API3)
const patchedProfileSchema = Joi.object({
  full_name: Joi.string().min(2).max(80).optional(),
  email: Joi.string().email().max(120).optional(),
  phone: Joi.string().pattern(/^[0-9]{9,15}$/).optional(),
}).options({ abortEarly: false, allowUnknown: false });"""
    )

    add_figure(
        doc,
        SHOT_DIR / "evidence_04_bola_mass_before_after.png",
        "Hình 5.6. Bằng chứng chuỗi khai thác BOLA + Mass Assignment Trước và Sau khi vá mã nguồn",
        width_cm=15.4,
    )

    add_h2(doc, "5.4. Thực nghiệm phòng thủ tầng biên (WAF ModSecurity, SQLi & Rate Limiting)")
    add_body(
        doc,
        f"Kịch bản 5 (exploits/05_sqli_api.py) và Kịch bản 6 (exploits/06_bruteforce_flood.py) kiểm chứng sức mạnh phối hợp giữa tầng biên (ModSecurity WAF + Nginx Rate Limiter) và tầng ứng dụng/dữ liệu. Ở chế độ Vulnerable, payload SQL Injection {{\"username\":\"admin' -- \"}} vượt qua xác thực đăng nhập nhận JWT quản trị với HTTP {vp['05_sqli']['status_code']}; đồng thời script dò mật khẩu tuần tự gửi {vp['06_bruteforce']['attempts']} yêu cầu đã tìm ra mật khẩu yếu '{vp['06_bruteforce']['cracked_password']}' của tài khoản 'charlie' sau 10 lần thử mà không gặp bất kỳ giới hạn nào."
    )
    add_body(
        doc,
        f"Ở chế độ Patched + WAF On + Rate Limiting On: (1) Payload SQLi bị ModSecurity OWASP CRS Rule 942100 chặn ngay tại Edge Gateway trả về HTTP {pp['05_sqli']['status_code']} Forbidden; khi thử gửi thẳng tới cổng 3000 bỏ qua WAF, câu lệnh Prepared Statement (db.prepare(...).get(username)) vẫn vô hiệu hóa hoàn toàn payload và trả về HTTP {ad['sqli_direct_app']['status_code']} Unauthorized; (2) Với Brute-force 15 yêu cầu liên tiếp vào /api/auth/login, Edge Gateway cho phép tối đa 5 req/phút (burst=3) và chặn đứng {pp['06_bruteforce']['count_429_rate_limited']} yêu cầu vượt ngưỡng bằng HTTP 429 Too Many Requests."
    )

    add_figure(
        doc,
        SHOT_DIR / "evidence_05_06_sqli_bruteforce.png",
        "Hình 5.7. Bằng chứng phòng thủ nhiều lớp cho Kịch bản 5 (SQL Injection) và Kịch bản 6 (Brute-force)",
        width_cm=15.4,
    )

    add_h2(doc, "5.5. Thực nghiệm giám sát SOC & SIEM (Thu thập Log, Detection Rules và Dashboard)")
    add_body(
        doc,
        "Toàn bộ quá trình diễn tập Red Team (Pha A Vulnerable) và Blue Team (Pha B Patched + WAF On) được hệ thống SIEM (siem-monitoring/siem_server.py cùng bộ cấu hình Splunk savedsearches.conf) thu thập và tương quan tự động từ 3 nguồn nhật ký JSON chuẩn hóa. Hình 5.8 minh họa cặp bản ghi thực tế thu được từ logs/modsec_audit.jsonl (ModSecurity bắt XXE với Rule 999100/999101, anomaly_score=10) và logs/app_security.jsonl (ứng dụng REST ghi nhận JWT_ALG_MISMATCH)."
    )

    add_figure(
        doc,
        SHOT_DIR / "evidence_modsec_audit_log.png",
        "Hình 5.8. Nhật ký JSON thực tế trích xuất từ ModSecurity WAF Audit Log và Application Security Log",
        width_cm=15.4,
    )

    add_code_block(
        doc,
        "Đoạn mã 5.3. Bộ 6 truy vấn SPL Detection Rules trong siem-monitoring/splunk/savedsearches.conf",
        """# Rule 1: Phát hiện API Brute-force (OWASP API4)
index=webservice_logs uri_path="/api/auth/login" (status=401 OR status=423 OR status=429)
| bucket _time span=1m | stats count as failed_attempts by _time, src_ip | where failed_attempts >= 8

# Rule 2: Phát hiện BOLA / ID Enumeration (OWASP API1)
index=webservice_logs uri_path="/api/transactions/*" (status=403 OR status=404 OR event_type="BOLA_DATA_EXPOSURE")
| bucket _time span=1m | stats dc(uri_path) as unique_ids_probed by _time, src_ip, user_id | where unique_ids_probed >= 5

# Rule 3 & 4: Phát hiện Mass Assignment (API3) và JWT Forgery (API2)
index=webservice_logs event_type IN ("MASS_ASSIGNMENT_ATTEMPT","JWT_ALG_NONE_ACCEPTED","JWT_ALG_MISMATCH","JWT_INVALID_SIGNATURE")

# Rule 5 & 6: Phát hiện XXE / XML Bomb (Rule 999100/999101) và SQL Injection (Rule 942100)
index=webservice_logs matched_rules{}.rule_id IN ("999100","999101","942100") OR event_type IN ("XXE_BLOCKED","XML_BOMB_BLOCKED","SQLI_NEUTRALIZED_BY_PARAM_QUERY")"""
    )

    add_body(
        doc,
        f"Kết quả tổng hợp trên PayHub SIEM & SOC Dashboard (Hình 5.9) ghi nhận chính xác {siem_kpis['total_events']} sự kiện nhật ký ({siem_kpis['nginx_requests']} từ Nginx Edge Access, {siem_kpis['modsec_events']} từ ModSecurity Audit, {siem_kpis['app_security_events']} từ ứng dụng REST/SOAP), kích hoạt {siem_kpis['total_alerts']} cảnh báo tương quan phủ kín cả 6 Detection Rules: API_Brute_Force ({siem_rules.get('API_Brute_Force', 0)}), BOLA_ID_Enumeration ({siem_rules.get('BOLA_ID_Enumeration', 0)}), Mass_Assignment_Attempt ({siem_rules.get('Mass_Assignment_Attempt', 0)}), JWT_Forgery_Bypass ({siem_rules.get('JWT_Forgery_Bypass', 0)}), XXE_XML_Bomb_Attack ({siem_rules.get('XXE_XML_Bomb_Attack', 0)}) và SQL_Injection_Attack ({siem_rules.get('SQL_Injection_Attack', 0)})."
    )

    add_figure(
        doc,
        SHOT_DIR / "siem_soc_dashboard.png",
        "Hình 5.9. Ảnh chụp thực tế PayHub SIEM & SOC Monitoring Dashboard hiển thị 147 sự kiện và 19 cảnh báo",
        width_cm=15.4,
    )

    doc.add_page_break()
    add_h2(doc, "5.6. Ma trận đánh giá tổng hợp Trước – Sau và Kết luận")
    add_body(
        doc,
        "Bảng 5.2 tổng hợp toàn bộ kết quả thực nghiệm đối chứng giữa trạng thái Vulnerable và trạng thái Patched + WAF + SIEM trên cả 6 kịch bản tấn công đặc thù cùng kiểm thử chức năng nghiệp vụ hợp lệ (Baseline)."
    )

    add_table(
        doc,
        ["STT", "Kịch bản tấn công", "OWASP", "Trước (Vulnerable)", "Sau (Patched + WAF)", "Cảnh báo SIEM"],
        [
            ["01", "XXE File Read trên SOAP", "API8 / API7", "HTTP 200: Lộ tệp /etc/passwd sandbox", "WAF Rule 999100 (403) + Tắt DTD & XSD (400)", f"XXE_XML_Bomb_Attack\n({siem_rules.get('XXE_XML_Bomb_Attack', 0)} cảnh báo SOAP)"],
            ["02", "XML Bomb (Billion Laughs)", "API4 / XML", f"HTTP 200: 839B -> 3,08MB, 12.200KB RAM ({vp['02_xml_bomb']['elapsed_ms']}ms)", f"WAF 403 ({pp['02_xml_bomb']['elapsed_ms']}ms) / App 400 ({ad['xml_bomb_direct_app']['elapsed_ms']}ms), 0KB RAM", "XXE_XML_Bomb_Attack\n(CRITICAL)"],
            ["03", "JWT Forgery (alg:none & Weak Key)", "API2", "HTTP 200: Cả alg:none & crack 'secret123' đều truy cập Admin", "HTTP 401: Whitelist HS256 + Secret 256-bit + Check iss", f"JWT_Forgery_Bypass\n({siem_rules.get('JWT_Forgery_Bypass', 0)} cảnh báo)"],
            ["04A", "BOLA / IDOR Enumeration", "API1", f"HTTP 200: Lộ {vp['04_bola_mass_assignment']['bola']['leaked_foreign_tx_count']} giao dịch của Bob/Admin", f"HTTP 403: Chặn đủ {pp['04_bola_mass_assignment']['bola']['denied_403_count']} truy vấn trái phép bằng RBAC", f"BOLA_ID_Enumeration\n({siem_rules.get('BOLA_ID_Enumeration', 0)} cảnh báo)"],
            ["04B", "Mass Assignment Profile", "API3", "HTTP 200: Tự nâng role='admin',\nbalance=99.999.999", "HTTP 400: Joi DTO Whitelist chặn forbidden fields", f"Mass_Assignment_Attempt\n({siem_rules.get('Mass_Assignment_Attempt', 0)} cảnh báo)"],
            ["05", "SQL Injection tại Login", "API8", "HTTP 200: Payload admin' -- lấy JWT Admin", "WAF CRS 942100 (403) + Prepared Query (401)", f"SQL_Injection_Attack\n({siem_rules.get('SQL_Injection_Attack', 0)} cảnh báo)"],
            ["06", "API Brute-force Login Flood", "API4", f"HTTP 200: Dò ra '123456' sau {vp['06_bruteforce']['attempts']} lần thử (0 lần 429)", f"Chặn {pp['06_bruteforce']['count_429_rate_limited']}/{pp['06_bruteforce']['attempts']} req bằng HTTP 429 Rate Limit", f"API_Brute_Force\n({siem_rules.get('API_Brute_Force', 0)} cảnh báo)"],
        ],
        col_widths_cm=[1.3, 2.5, 1.9, 3.2, 3.2, 3.7],
        caption="Bảng 5.2. Ma trận tổng hợp đánh giá Tấn công – Phòng thủ – Giám sát Trước và Sau",
    )

    add_callout_box(
        doc,
        "KẾT LUẬN CHUNG VÀ BÀI HỌC KINH NGHIỆM",
        "1. Kiểm thử Baseline chức năng hợp lệ (tra cứu hóa đơn INV-2026-001, đăng nhập Alice, xem giao dịch 1001 của chính mình, cập nhật full_name) đều đạt HTTP 200 ở cả hai chế độ, khẳng định lớp phòng thủ không gây gián đoạn nghiệp vụ (Zero False Positive).\n"
        "2. Thực nghiệm khẳng định bảo mật Web Service bắt buộc phải tuân thủ triết lý Phòng thủ nhiều lớp (Defense-in-Depth): WAF và Rate Limiter ở tầng biên xử lý hiệu quả XXE, SQLi và Flood, nhưng tuyệt đối không thay thế được Secure Coding (RBAC, DTO Whitelist, Parameterized Query, JWT Whitelist) tại tầng ứng dụng.\n"
        "3. Việc hợp nhất 3 nguồn log JSON về SIEM cho phép SOC phát hiện tức thì cả tấn công lớp mạng/biên lẫn tấn công logic nghiệp vụ như quét BOLA hay Mass Assignment.\n"
        "4. Hướng mở rộng tương lai: Tích hợp xác thực chữ ký XML Signature (WS-Security) đầy đủ cho SOAP, bổ sung dịch vụ GraphQL/gRPC thực nghiệm và tự động hóa chặn IP động (SOAR) kết nối giữa SIEM và Edge Gateway."
    )


def build_references_and_appendix(doc):
    add_chapter_title(doc, "TÀI LIỆU THAM KHẢO")

    refs = [
        "[1] OWASP Foundation (2023), OWASP API Security Top 10 – 2023 Edition, https://owasp.org/API-Security/",
        "[2] Jones, M., Bradley, J., & Sakimura, N. (2015), RFC 7519: JSON Web Token (JWT), Internet Engineering Task Force (IETF).",
        "[3] Hardt, D. (2012), RFC 6749: The OAuth 2.0 Authorization Framework, Internet Engineering Task Force (IETF).",
        "[4] W3C Recommendation (2007), SOAP Version 1.2 Part 1: Messaging Framework & Web Services Description Language (WSDL), https://www.w3.org/TR/soap12/",
        "[5] OWASP ModSecurity Core Rule Set (CRS) Documentation, https://coreruleset.org/docs/",
        "[6] OWASP XML External Entity (XXE) Prevention Cheat Sheet, https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html",
        "[7] Rescorla, E. (2018), RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3, IETF.",
        "[8] Splunk Inc., Splunk Search Processing Language (SPL) & Correlation Searches Documentation.",
        "[9] Slide bài giảng học phần An ninh mạng – Trường Công nghệ Thông tin và Truyền thông (SoICT), Đại học Bách khoa Hà Nội.",
        "[10] Tài liệu tham khảo kế thừa: Báo cáo tiểu luận Nhóm 18 (học phần An ninh mạng) – Đề tài Web Service. An toàn và bảo mật Web Service.",
    ]
    for ref in refs:
        add_body(doc, ref, indent=False)

    add_chapter_title(doc, "PHỤ LỤC: HƯỚNG DẪN CÀI ĐẶT VÀ TÁI LẬP HỆ THỐNG LAB")

    add_h2(doc, "A.1. Cấu trúc thư mục Repository")
    add_code_block(
        doc,
        "Cấu trúc mã nguồn dự án webservice-security-lab/",
        """webservice-security-lab/
├── docker-compose.yml       # Docker Compose (dmz_net, internal_net, monitor_net)
├── .env.example             # Biến môi trường SECURITY_MODE & WAF_MODE
├── start_local_lab.ps1      # Khởi chạy Local Lightweight Runtime (Windows)
├── stop_local_lab.ps1       # Dừng toàn bộ tiến trình Lab
├── edge-gateway/            # Edge HTTPS Proxy, TLS Certs & ModSecurity WAF
├── services/
│   ├── soap-service/        # SOAP/XML Gateway + WSDL/XSD + Sandbox
│   └── rest-service/        # RESTful Core API (Node.js + SQLite + Swagger UI)
├── siem-monitoring/         # SIEM Server + SOC Dashboard + Splunk/ELK configs
├── exploits/                # 6 kịch bản khai thác + run_all_scenarios.py
└── docs/                    # Sơ đồ, ảnh chụp bằng chứng & Báo cáo Word/PDF"""
    )

    add_h2(doc, "A.2. Hướng dẫn chạy kiểm thử đối chứng Trước – Sau tự động")
    add_code_block(
        doc,
        "Các lệnh khởi chạy và kiểm chứng kết quả thực nghiệm",
        """# 1. Cài đặt thư viện nhẹ cho Python & Node.js (< 50 MB)
pip install -r services/soap-service/requirements.txt
cd services/rest-service && npm install && cd ../..

# 2. Chạy toàn bộ bộ kiểm thử tự động (Pha A -> Pha B)
python exploits/run_all_scenarios.py

# 3. Khởi chạy thủ công để kiểm thử Swagger UI / Postman / SIEM UI
.\\start_local_lab.ps1 -Mode vulnerable
.\\start_local_lab.ps1 -Mode patched
.\\stop_local_lab.ps1

# 4. Hoặc triển khai bằng Docker Compose trên máy có cài Docker Engine
docker compose up -d --build"""
    )
