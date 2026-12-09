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


def build_chapter_3(doc):
    add_chapter_title(doc, "CHƯƠNG 3: RỦI RO VÀ CÁC KỸ THUẬT TẤN CÔNG WEB SERVICE")

    add_h2(doc, "3.1. Tổng quan chuẩn OWASP API Security Top 10 (2023)")
    add_body(
        doc,
        "Khác với ứng dụng web truyền thống nơi rủi ro thường xoay quanh việc hiển thị HTML trên trình duyệt (như Reflected XSS hay CSRF dựa trên cookie phiên), các hệ thống Web Service và API hiện đại mang những đặc thù rủi ro riêng biệt liên quan đến phân quyền ở mức đối tượng, cơ chế token phi trạng thái, cấu hình bộ phân tích cú pháp (XML/JSON) và quản lý tài nguyên tính toán. Để chuẩn hóa nhận diện mối đe dọa, tổ chức OWASP đã ban hành bộ chuẩn OWASP API Security Top 10 phiên bản 2023, đóng vai trò khung xương sống cho kiểm thử và phòng thủ API hiện nay."
    )
    add_body(
        doc,
        "Bảng 3.1 tóm tắt toàn bộ 10 nhóm rủi ro trọng yếu trong OWASP API Security Top 10 (2023) và ánh xạ trực tiếp sang các kịch bản tấn công thực nghiệm được cài đặt trên hệ thống Lab PayHub của nhóm."
    )

    add_table(
        doc,
        ["Mã OWASP", "Tên nhóm lỗ hổng (2023)", "Bản chất kỹ thuật cốt lõi", "Ánh xạ kịch bản trong Lab PayHub"],
        [
            ["API1:2023", "Broken Object Level Authorization (BOLA / IDOR)", "API chỉ xác thực đã đăng nhập nhưng không kiểm tra quyền sở hữu đối với ID đối tượng được truy vấn.", "Kịch bản 4A: User 'alice' quét /api/transactions/1001..1012 đọc trộm giao dịch của 'bob' và 'admin'."],
            ["API2:2023", "Broken Authentication", "Cơ chế xác thực yếu (JWT alg:none, secret yếu, thiếu lockout, không kiểm tra exp/iss).", "Kịch bản 3: Giả mạo JWT alg:none & Brute-force secret 'secret123' truy cập /api/admin/audit."],
            ["API3:2023", "Broken Object Property Level Authorization", "Cho phép client ghi đè hoặc đọc các thuộc tính nhạy cảm của đối tượng (Mass Assignment / Excessive Data Exposure).", "Kịch bản 4B: Gửi PUT /api/users/profile chèn trường 'role':'admin' & 'balance':99999999."],
            ["API4:2023", "Unrestricted Resource Consumption", "Thiếu giới hạn tần suất, kích thước payload hoặc độ sâu phân giải gây cạn kiệt CPU/RAM.", "Kịch bản 2 (XML Bomb Billion Laughs) & Kịch bản 6 (Brute-force Login Flood)."],
            ["API5:2023", "Broken Function Level Authorization", "Người dùng thường gọi được endpoint chức năng quản trị do thiếu kiểm tra vai trò (RBAC).", "Kiểm thử leo thang truy cập GET /api/admin/audit với tài khoản user."],
            ["API6:2023", "Unrestricted Access to Sensitive Business Flows", "Lạm dụng tự động hóa luồng nghiệp vụ nhạy cảm (chuyển tiền hàng loạt, spam tạo tài khoản).", "Kiểm soát luồng /api/transactions/transfer và hạn mức giao dịch."],
            ["API7:2023", "Server-Side Request Forgery (SSRF)", "Lợi dụng API hoặc XML External Entity ép server gửi request tới tài nguyên nội bộ/Cloud Metadata.", "Kịch bản 1 (Biến thể XXE SSRF tới 169.254.169.254 trong SandboxLabResolver)."],
            ["API8:2023", "Security Misconfiguration", "Cấu hình mặc định thiếu an toàn: bật DTD trong XML Parser, nối chuỗi SQL, thiếu HSTS/WAF, lộ WSDL.", "Kịch bản 1 (XXE DTD bật sẵn) & Kịch bản 5 (SQL Injection tại /api/auth/login)."],
            ["API9:2023", "Improper Inventory Management", "Bỏ quên phiên bản API cũ (/api/v1/vuln/*), thiếu tài liệu OpenAPI hoặc WSDL bị rò rỉ không kiểm soát.", "Quản lý danh mục endpoint OpenAPI & kiểm soát truy cập /soap/wsdl khi Patched."],
            ["API10:2023", "Unsafe Consumption of APIs", "Tin tưởng mù quáng dữ liệu trả về từ API/XML đối tác bên thứ ba mà không xác thực Schema.", "Tiếp nhận XML báo cáo/hóa đơn từ đối tác tại /soap/invoice thiếu XSD Schema."],
        ],
        col_widths_cm=[2.1, 3.8, 4.9, 5.0],
        caption="Bảng 3.1. Ánh xạ chuẩn OWASP API Security Top 10 (2023) sang các kịch bản thực nghiệm PayHub",
    )

    add_h2(doc, "3.2. Tấn công đặc thù trên SOAP/XML Web Service")
    add_h3(doc, "3.2.1. Tấn công XXE (XML External Entity – In-band File Read & SSRF)")
    add_body(
        doc,
        "Lỗ hổng XXE (OWASP API8:2023 / API7:2023) phát sinh khi bộ phân tích cú pháp XML (XML Parser) phía máy chủ cho phép xử lý khai báo Document Type Definition (DTD) và phân giải các thực thể bên ngoài (External Entities – từ khóa SYSTEM hoặc PUBLIC). Trong chuẩn XML 1.0, DTD cho phép định nghĩa một thực thể trỏ tới tệp cục bộ qua giao thức file:// hoặc một URL qua http://. Nếu ứng dụng nhận thông điệp SOAP Envelope từ đối tác và phản chiếu lại nội dung thẻ XML (ví dụ <invoiceId>) trong SOAP Response hoặc SOAP Fault, kẻ tấn công sẽ thực hiện kỹ thuật In-band XXE để trích xuất trực tiếp tệp cấu hình, mã nguồn, khóa bí mật hoặc tệp /etc/passwd của container máy chủ."
    )

    add_figure(
        doc,
        DIAG_DIR / "fig3_1_xxe_attack_chain.png",
        "Hình 3.1. Sơ đồ chuỗi khai thác tấn công XXE (Local File Read & SSRF) trên dịch vụ SOAP/XML",
        width_cm=15.4,
    )

    add_code_block(
        doc,
        "Mẫu Payload 3.1. Thông điệp SOAP Envelope chèn thực thể ngoài XXE đọc tệp /etc/passwd",
        """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [
  <!ENTITY xxe SYSTEM "file:///etc/passwd">
]>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:pay="http://payhub.vn/partner/soap">
  <soapenv:Body>
    <pay:GetInvoiceRequest>
      <pay:partnerCode>BANK_VN_01</pay:partnerCode>
      <pay:invoiceId>&xxe;</pay:invoiceId>
    </pay:GetInvoiceRequest>
  </soapenv:Body>
</soapenv:Envelope>"""
    )

    add_body(
        doc,
        "Ngoài việc đọc tệp cục bộ, kẻ tấn công có thể thay đường dẫn file:/// bằng http://169.254.169.254/latest/meta-data/ hoặc địa chỉ IP nội bộ (http://10.0.0.5:8080) để biến XML Parser thành bàn đạp cho tấn công SSRF (Server-Side Request Forgery), qua đó thăm dò hạ tầng mạng nội bộ (internal_net) vốn không thể truy cập trực tiếp từ Internet."
    )

    add_h3(doc, "3.2.2. Tấn công XML Bomb (Billion Laughs DoS)")
    add_body(
        doc,
        "Khác với XXE cần truy xuất tài nguyên ngoài, XML Bomb (còn gọi là Billion Laughs Attack – nhóm API4:2023) chỉ sử dụng các thực thể nội bộ (Internal Entities) lồng ghép đệ quy theo cấp số nhân. Kẻ tấn công định nghĩa một chuỗi gốc ngắn (&lol;) ở tầng 0, sau đó định nghĩa thực thể tầng i tham chiếu lặp lại k lần thực thể tầng i-1. Với độ sâu d = 9 và hệ số lặp k = 10, chỉ một gói tin XML nhỏ gọn khoảng 1 KB sẽ phình to thành 10^9 bản sao (hơn 3 GB văn bản) ngay trong bộ nhớ RAM khi XML Parser mở rộng DOM tree, nhanh chóng gây cạn kiệt RAM/CPU (OOM Killer) và làm sập dịch vụ SOAP."
    )
    add_body(
        doc,
        "Trong thực nghiệm an toàn của hệ thống PayHub, nhóm sử dụng biến thể kiểm soát gồm 7 tầng lồng ghép hệ số 6 (6^7 = 279.936 lần lặp chuỗi 'PAYHUB_DOS_'), biến một gói tin đầu vào chỉ 839 Bytes thành 3.079.296 ký tự (~3,08 MB, hệ số khuếch đại ~3.670 lần) và làm bộ nhớ đỉnh cấp phát cho XML parser tăng vọt lên 12.200 KB chỉ trong một yêu cầu đơn lẻ."
    )

    add_h3(doc, "3.2.3. WSDL Enumeration và SOAP Action Spoofing")
    add_body(
        doc,
        "Khi dịch vụ SOAP công khai không kiểm soát tệp mô tả tại đường dẫn ?wsdl hoặc /soap/wsdl, kẻ tấn công có thể thu thập toàn bộ danh sách hàm nghiệp vụ ẩn (ví dụ ImportReport, VerifyTransaction), kiểu dữ liệu và quy tắc định dạng để xây dựng payload tấn công chính xác. Ngoài ra, nếu gateway hoặc parser định tuyến dựa trên HTTP header SOAPAction thay vì kiểm tra thẻ con thực tế bên trong <soapenv:Body>, kẻ tấn công có thể giả mạo SOAPAction nhằm vượt qua cơ chế kiểm soát truy cập ở tầng biên."
    )

    add_h2(doc, "3.3. Tấn công xác thực và ủy quyền trên RESTful API")
    add_h3(doc, "3.3.1. Tấn công JSON Web Token (JWT Attacks – OWASP API2:2023)")
    add_body(
        doc,
        "JSON Web Token (định nghĩa tại RFC 7519) là chuẩn token phổ biến nhất cho RESTful API phi trạng thái, gồm ba phần ngăn cách bởi dấu chấm: Header.Payload.Signature mã hóa Base64URL. Do server không lưu phiên trạng thái mà tin tưởng trực tiếp các khai báo (claims) như id, username, role sau khi xác minh chữ ký, bất kỳ lỗ hổng nào trong khâu kiểm chứng JWT đều dẫn tới leo thang đặc quyền tức thì."
    )

    add_figure(
        doc,
        DIAG_DIR / "fig3_2_jwt_forgery_chain.png",
        "Hình 3.2. Cấu trúc JWT (RFC 7519) và hai kỹ thuật giả mạo alg:none / Weak Secret",
        width_cm=15.4,
    )

    add_bullet(doc, "Kỹ thuật 1 – Tấn công 'alg: none' (Algorithm None Bypass): ", "Chuẩn JWT định nghĩa giá trị 'alg': 'none' cho token không ký. Nếu mã nguồn xác thực phía server đọc trực tiếp trường alg từ Header do client gửi lên mà không áp dụng whitelist thuật toán, kẻ tấn công chỉ cần đổi Header thành {\"alg\":\"none\",\"typ\":\"JWT\"}, sửa Payload thành {\"role\":\"admin\"} và xóa phần Signature (giữ nguyên dấu chấm cuối) để vượt qua xác thực hoàn toàn.")
    add_bullet(doc, "Kỹ thuật 2 – Bẻ khóa Secret yếu (Weak HS256 Secret Brute-Force): ", "Với thuật toán đối xứng HMAC-SHA256 (HS256), cùng một chuỗi khóa bí mật được dùng để ký và xác minh. Nếu lập trình viên hardcode secret yếu dễ đoán (như 'secret123', '123456', 'payhub'), kẻ tấn công có thể lấy một JWT hợp lệ của tài khoản thường, chạy dò từ điển offline bằng hashcat hoặc jwt_tool trong vài mili-giây để khôi phục secret rồi tự do ký lại token với quyền admin.")
    add_bullet(doc, "Kỹ thuật 3 – Key Confusion (RS256 sang HS256) và thiếu thu hồi Token: ", "Nếu server dùng cặp khóa bất đối xứng RS256 nhưng hàm verify chấp nhận cả HS256 và RS256, kẻ tấn công có thể lấy Public Key công khai làm khóa bí mật cho thuật toán HS256 để đánh lừa server. Ngoài ra, nếu thiếu kiểm tra hạn mức exp/iss hoặc thiếu danh sách thu hồi (jti blacklist) khi người dùng đăng xuất, token bị lộ vẫn có hiệu lực cho tới khi hết hạn.")

    add_h3(doc, "3.3.2. Cấu hình sai OAuth 2.0 (OAuth 2.0 Misconfiguration)")
    add_body(
        doc,
        "Trong kiến trúc OAuth 2.0 (RFC 6749), quy trình ủy quyền vận hành giữa bốn vai trò: Resource Owner (chủ tài nguyên), Client Application (ứng dụng khách), Authorization Server (máy chủ cấp token) và Resource Server (máy chủ API tài nguyên). Bốn lỗ hổng cấu hình phổ biến thường bị khai thác gồm: (1) Thiếu tham số ngẫu nhiên state dẫn đến tấn công CSRF ép nạn nhân liên kết tài khoản với tài khoản kẻ tấn công; (2) Kiểm tra lỏng lẻo redirect_uri (so khớp substring/wildcard thay vì exact match) cho phép Open Redirect làm rò rỉ Authorization Code hoặc Access Token sang tên miền độc hại; (3) Sử dụng Implicit Flow (response_type=token) truyền token trực tiếp qua URL fragment dễ lộ qua lịch sử trình duyệt/Referer – giải pháp chuẩn hiện nay là bắt buộc dùng Authorization Code Flow kết hợp PKCE (Proof Key for Code Exchange); và (4) Không kiểm tra tham số scope tại Resource Server khiến token chỉ có quyền đọc (read:profile) vẫn gọi được API ghi/chuyển tiền."
    )

    add_h2(doc, "3.4. Tấn công logic nghiệp vụ và tiêm dữ liệu")
    add_h3(doc, "3.4.1. BOLA / IDOR – Vượt quyền truy cập mức đối tượng (OWASP API1:2023)")
    add_body(
        doc,
        "Broken Object Level Authorization (BOLA, trước đây gọi là IDOR – Insecure Direct Object Reference) liên tục đứng vị trí số 1 trong bảng xếp hạng OWASP API Security Top 10. Lỗ hổng xảy ra khi endpoint API nhận định danh tài nguyên từ URL, query hoặc JSON body (ví dụ GET /api/transactions/1003), kiểm tra người dùng đã đăng nhập (có JWT hợp lệ – tức vượt qua bước Authentication), nhưng quên kiểm tra liệu người dùng đó có phải chủ sở hữu giao dịch hay không (thiếu bước Authorization)."
    )
    add_body(
        doc,
        "Khi kết hợp với định danh số nguyên tự tăng dễ đoán (1001, 1002, 1003...), kẻ tấn công chỉ cần một vòng lặp tự động (Burp Intruder hoặc script Python) để vét cạn toàn bộ dữ liệu giao dịch tài chính và ghi chú mật của hàng nghìn người dùng khác. Đặc biệt, vì từng request đều mang JWT hợp lệ và không chứa ký tự mã độc SQL/XSS, các tường lửa WAF dựa trên chữ ký truyền thống gần như không thể tự chặn BOLA."
    )

    add_h3(doc, "3.4.2. Mass Assignment / BOPLA – Gán hàng loạt thuộc tính (OWASP API3:2023)")
    add_body(
        doc,
        "Mass Assignment (thuộc nhóm API3:2023 – Broken Object Property Level Authorization) xảy ra khi ứng dụng tự động ánh xạ toàn bộ các trường JSON trong req.body từ client vào câu lệnh cập nhật cơ sở dữ liệu hoặc mô hình ORM mà không lọc qua danh sách cho phép (DTO Whitelist). Ví dụ tại endpoint PUT /api/users/profile vốn chỉ thiết kế cho phép người dùng đổi họ tên, email và số điện thoại; nếu kẻ tấn công chèn thêm hai cặp khóa {\"role\": \"admin\", \"balance\": 99999999} vào JSON payload, hệ thống lỗi sẽ ghi trực tiếp vào bảng users, dẫn đến leo thang đặc quyền từ user lên admin và gian lận số dư ví điện tử ngay lập tức."
    )

    add_h3(doc, "3.4.3. SQL Injection và NoSQL Injection qua tham số API (OWASP API8:2023)")
    add_body(
        doc,
        "Dù dữ liệu gửi lên RESTful API được đóng gói dưới dạng JSON thay vì HTML form truyền thống, lỗ hổng Injection vẫn xảy ra nghiêm trọng nếu backend ghép chuỗi trực tiếp từ giá trị trường JSON vào câu truy vấn cơ sở dữ liệu. Với SQL Injection trên SQLite/PostgreSQL/MySQL, chuỗi username dạng \"admin' -- \" biến truy vấn xác thực thành:"
    )
    add_code_block(
        doc,
        "Minh họa 3.2. Biến đổi truy vấn SQL Injection & NoSQL Injection qua tham số API",
        """-- (A) SQL Injection tại POST /api/auth/login (payload: admin' -- )
SELECT id, username, role, balance FROM users
WHERE username = 'admin' -- ' AND password_plain = 'any_password'

// (B) NoSQL Injection trên MongoDB khi không ép kiểu chuỗi (payload JSON):
// { "username": "admin", "password": { "$ne": "" } }
db.users.findOne({ username: "admin", password: { $ne: "" } });"""
    )
    add_body(
        doc,
        "Toàn bộ điều kiện kiểm tra mật khẩu phía sau dấu '--' bị vô hiệu hóa thành chú thích, cho phép kẻ tấn công đăng nhập thẳng vào tài khoản quản trị và nhận JWT hợp lệ. Tương tự, trên các hệ cơ sở dữ liệu NoSQL như MongoDB, nếu backend truyền thẳng đối tượng JSON chưa kiểm tra kiểu dữ liệu (string vs object) vào hàm findOne(), kẻ tấn công có thể gửi {\"username\": \"admin\", \"password\": {\"$ne\": \"\"}} để vượt qua bước so sánh mật khẩu."
    )

    add_h2(doc, "3.5. Tấn công cạn kiệt tài nguyên (API4) và tấn công mở rộng GraphQL / gRPC")
    add_body(
        doc,
        "Ở nhóm rủi ro API4:2023 (Unrestricted Resource Consumption), nếu API xác thực POST /api/auth/login không áp đặt giới hạn tần suất (Rate Limiting) tại Gateway và khóa tài khoản tạm thời (Account Lockout) tại ứng dụng, kẻ tấn công dễ dàng thực hiện Brute-force hoặc Credential Stuffing đa luồng hàng trăm yêu cầu mỗi giây để dò mật khẩu yếu. Trong môi trường thực tế, kẻ tấn công còn thường tìm cách vượt qua bộ đếm IP của Rate Limiter bằng cách giả mạo các HTTP Header như X-Forwarded-For, X-Real-IP hoặc luân chuyển địa chỉ IP qua mạng proxy."
    )
    add_body(
        doc,
        "Đối với các dịch vụ GraphQL và gRPC mở rộng, tấn công cạn kiệt tài nguyên thể hiện dưới dạng truy vấn vòng tròn lồng nhau (Circular Nested Queries ví dụ user -> orders -> user -> orders sâu 20 tầng) hoặc gộp 500 câu truy vấn vào một mảng JSON duy nhất (GraphQL Query Batching) nhằm vượt qua ngưỡng giới hạn số HTTP request/phút của tầng biên. Tương tự, trên gRPC, kẻ tấn công có thể dùng công cụ grpcurl khai thác dịch vụ gRPC Server Reflection nếu quên tắt trên production để liệt kê toàn bộ các phương thức nội bộ và gửi thông điệp Protobuf kích thước lớn làm nghẽn luồng HTTP/2."
    )

    add_code_block(
        doc,
        "Mẫu Payload 3.3. Minh họa tấn công GraphQL Query Depth DoS và Alias Batching vượt Rate Limit",
        """# 1. Truy vấn đệ quy sâu (GraphQL Nested Query DoS)
query DeepDos { user(id: 1) { orders { owner { orders { owner { balance } } } } } }

# 2. Gộp nhiều lời gọi vào 1 HTTP Request duy nhất (Bypass Rate Limit Brute-force OTP)
query BatchOtp {
  t1: verifyOtp(code: "0001") { ok }
  t2: verifyOtp(code: "0002") { ok }
  t3: verifyOtp(code: "0003") { ok }
}"""
    )


def build_chapter_4(doc):
    add_chapter_title(doc, "CHƯƠNG 4: NGUYÊN TẮC VÀ CƠ CHẾ BẢO MẬT NHIỀU LỚP")

    add_h2(doc, "4.1. Chiến lược Phòng thủ nhiều lớp (Defense-in-Depth 5 tầng)")
    add_body(
        doc,
        "Nguyên lý cốt lõi của An ninh mạng hiện đại khẳng định rằng không tồn tại một cơ chế bảo vệ đơn lẻ nào có thể ngăn chặn tuyệt đối mọi hình thức tấn công. Một tường lửa WAF mạnh vẫn không thể tự phát hiện lỗi logic nghiệp vụ như BOLA hay Mass Assignment; ngược lại, mã nguồn viết an toàn vẫn có nguy cơ bị làm ngập băng thông bởi tấn công DoS/Brute-force nếu thiếu lớp kiểm soát tại biên mạng. Do đó, chiến lược Phòng thủ nhiều lớp (Defense-in-Depth) tổ chức các lớp bảo vệ độc lập nhưng bổ trợ lẫn nhau theo 5 tầng từ ngoài vào trong như minh họa ở Hình 4.1."
    )

    add_figure(
        doc,
        DIAG_DIR / "fig4_1_defense_in_depth.png",
        "Hình 4.1. Mô hình chiến lược Phòng thủ nhiều lớp (Defense-in-Depth) 5 tầng cho Web Service",
        width_cm=15.4,
    )

    add_body(
        doc,
        "Trong kiến trúc 5 tầng này, nếu kẻ tấn công vượt qua hoặc vô hiệu hóa được lớp WAF ở tầng biên (ví dụ thông qua kỹ thuật obfuscation hoặc truy cập nội bộ), cơ chế Parameterized Query, tắt DTD, kiểm tra RBAC và DTO Whitelist ở Tầng 3–4 vẫn chặn đứng hoàn toàn cuộc tấn công. Đồng thời, mọi hành vi thăm dò và ngăn chặn tại từng tầng đều được chuẩn hóa nhật ký đẩy về Tầng 5 (SIEM/SOC) để tương quan sự kiện và phát cảnh báo sớm."
    )

    add_h2(doc, "4.2. Bảo mật kênh truyền (TLS 1.2/1.3, mTLS và HSTS)")
    add_body(
        doc,
        "Mọi giao tiếp giữa client, đối tác và Web Service đều phải được bảo vệ bằng giao thức TLS (Transport Layer Security) để đảm bảo ba thuộc tính: Bí mật (Confidentiality – chống nghe lén gói tin), Toàn vẹn (Integrity – chống chỉnh sửa trên đường truyền) và Xác thực máy chủ (Authentication – chống tấn công Man-in-the-Middle thông qua chứng chỉ số X.509)."
    )
    add_bullet(doc, "Chuẩn hóa cấu hình TLS 1.2 / TLS 1.3: ", "Bắt buộc vô hiệu hóa hoàn toàn các phiên bản lỗi thời chứa lỗ hổng nghiêm trọng (SSL 2.0, SSL 3.0, TLS 1.0, TLS 1.1) và loại bỏ các bộ mã yếu (RC4, 3DES, MD5). Ưu tiên TLS 1.3 với cơ chế bắt tay 1-RTT nhanh hơn, bắt buộc Forward Secrecy (ECDHE/X25519) và mã hóa đối xứng AEAD (AES-256-GCM hoặc ChaCha20-Poly1305).")
    add_bullet(doc, "Ép buộc HTTPS và HSTS: ", "Tất cả kết nối HTTP trên cổng 80/8080 phải tự động chuyển hướng 301 sang HTTPS, đồng thời máy chủ biên trả về header Strict-Transport-Security: max-age=31536000; includeSubDomains (HSTS) nhằm chống tấn công hạ cấp giao thức (SSL Stripping).")
    add_bullet(doc, "Xác thực hai chiều (mTLS – Mutual TLS): ", "Đối với lưu lượng nội bộ giữa API Gateway và Microservices hoặc kết nối SOAP B2B giữa PayHub và ngân hàng đối tác, mTLS yêu cầu cả client và server đều xuất trình chứng chỉ X.509 hợp lệ để xác thực lẫn nhau trước khi thiết lập kênh truyền.")

    add_table(
        doc,
        ["Khía cạnh áp dụng", "SOAP Web Service", "RESTful API / GraphQL / gRPC"],
        [
            ["Vai trò của TLS/HTTPS", "Lớp bảo mật kênh truyền nền tảng, bổ sung cho WS-Security.", "Lớp bảo mật bắt buộc tuyệt đối cho mọi lưu lượng."],
            ["Bảo mật mức thông điệp", "Có: WS-Security mã hóa & ký số từng phần tử XML ngay cả khi qua trung gian.", "Không mặc định: Payload JSON trở thành bản rõ sau khi giải mã TLS tại Gateway."],
            ["Yêu cầu liên dịch vụ", "HTTPS + Chứng chỉ đối tác X.509 / WS-Trust.", "mTLS trong Service Mesh hoặc internal network cô lập."],
        ],
        col_widths_cm=[3.8, 6.0, 6.0],
        caption="Bảng 4.1. So sánh cơ chế áp dụng bảo mật kênh truyền TLS trên SOAP và RESTful API",
    )

    add_h2(doc, "4.3. Bảo mật tầng biên: API Gateway, Rate Limiting và WAF")
    add_body(
        doc,
        "Tầng biên (Edge/DMZ) là lá chắn đầu tiên tiếp nhận toàn bộ lưu lượng từ bên ngoài, chịu trách nhiệm giảm tải và loại bỏ các gói tin độc hại trước khi chạm tới máy chủ ứng dụng nội bộ. Ba trụ cột tại tầng biên gồm API Gateway, Rate Limiting và Web Application Firewall (WAF)."
    )
    add_bullet(doc, "API Gateway & Cô lập mạng nội bộ: ", "Gateway (triển khai bằng Nginx Reverse Proxy) là điểm mở cổng duy nhất ra ngoài (HTTPS 443/8443). Các dịch vụ backend REST và SOAP chỉ nằm trong mạng riêng cô lập (internal_net) và không mở cổng trực tiếp ra host hay Internet. Gateway cũng thực thi giới hạn kích thước thân gói tin (client_max_body_size 64k đối với SOAP) và timeout kết nối để chặn sớm gói tin quá khổ.")
    add_bullet(doc, "Rate Limiting (Chống API4 & Brute-force): ", "Sử dụng thuật toán Token Bucket hoặc Sliding Window trên địa chỉ IP/API Key (cấu hình Nginx limit_req_zone rate=5r/m burst=3 nodelay cho /api/auth/login). Khi lưu lượng vượt ngưỡng, Gateway lập tức từ chối tại biên với mã HTTP 429 Too Many Requests kèm header Retry-After mà không tốn tài nguyên xác thực mật khẩu (bcrypt) của backend.")
    add_bullet(doc, "ModSecurity WAF & OWASP Core Rule Set (CRS): ", "WAF hoạt động ở Tầng 7 (Application Layer) phân tích sâu thông điệp HTTP qua 5 pha xử lý (Phase 1: Request Headers, Phase 2: Request Body, Phase 3: Response Headers, Phase 4: Response Body, Phase 5: Audit Logging). OWASP CRS vận hành theo cơ chế Anomaly Scoring kết hợp Paranoia Level (PL1–PL4): mỗi quy tắc khớp sẽ cộng điểm rủi ro (ví dụ +5 cho mức CRITICAL tại rule 942100 SQLi, 941100 XSS hoặc 999100 XXE/DTD); khi tổng điểm đạt ngưỡng (inbound_anomaly_score_threshold = 5) ở chế độ SecRuleEngine On, WAF ngắt kết nối với HTTP 403 Forbidden và ghi chi tiết vào ModSecurity Audit Log.")

    add_code_block(
        doc,
        "Cấu hình 4.1. Luật ModSecurity tùy biến kết hợp OWASP CRS chặn XXE trên Edge Gateway",
        """# Rule 999100 & 999101 trong edge-gateway/modsecurity-custom.conf
SecRule REQUEST_BODY "@rx (?i)<!(?:DOCTYPE|ENTITY)\\b" \\
    "id:999100,phase:2,deny,status:403,log,msg:'XXE / DTD Declaration Detected',severity:'CRITICAL'"
SecRule REQUEST_BODY "@rx (?i)\\b(?:SYSTEM|PUBLIC)\\s+[\\\"'](?:file|http|https|ftp)://" \\
    "id:999101,phase:2,deny,status:403,log,msg:'External Entity URI Scheme Detected',severity:'CRITICAL'" """
    )

    add_figure(
        doc,
        DIAG_DIR / "fig4_2_tls_waf_models.png",
        "Hình 4.2. Quy trình bắt tay TLS 1.3 và So sánh hai mô hình lọc WAF (Negative vs. Positive Security)",
        width_cm=15.4,
    )

    add_body(
        doc,
        "Trong thực tế vận hành WAF, mô hình Negative Security Model (dựa trên danh sách đen chữ ký tấn công đã biết như OWASP CRS) dễ bật nhanh và chặn hiệu quả SQLi/XSS/XXE phổ biến, nhưng bất lực trước các lỗ hổng logic như BOLA hay Mass Assignment. Do đó, xu hướng hiện đại kết hợp thêm Positive Security Model (xác thực chặt Schema đầu vào theo XSD hoặc OpenAPI/JSON Schema) ngay tại Gateway hoặc lớp ứng dụng tạo thành mô hình Hybrid Security toàn diện."
    )

    add_h2(doc, "4.4. Bảo mật tầng thông điệp và tầng ứng dụng")
    add_h3(doc, "4.4.1. Bảo mật đặc thù cho SOAP/XML: WS-Security và Vô hiệu hóa DTD + XSD")
    add_body(
        doc,
        "Đối với dịch vụ SOAP trong hệ thống doanh nghiệp, chuẩn WS-Security mở rộng phần <soapenv:Header> nhằm đảm bảo an toàn ở mức thông điệp xuyên qua nhiều nút trung gian: (1) XML Signature đảm bảo tính toàn vẹn và chống chối bỏ; (2) XML Encryption mã hóa chọn lọc các phần tử XML nhạy cảm; (3) Security Token (UsernameToken, X.509 BinarySecurityToken, SAML Assertion) kết hợp WS-Trust / WS-SecureConversation để thiết lập phiên bảo mật tương tự cơ chế khóa phiên TLS."
    )

    add_code_block(
        doc,
        "Minh họa 4.2. Cấu trúc phần tử WS-Security UsernameToken & Digest trong SOAP Header",
        """<soapenv:Header>
  <wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd">
    <wsse:UsernameToken>
      <wsse:Username>BANK_VN_01</wsse:Username>
      <wsse:Password Type="...#PasswordDigest">Base64(SHA1(Nonce + Created + Secret))</wsse:Password>
      <wsse:Nonce>Lk9xP2mQ==</wsse:Nonce>
      <wsu:Created>2026-11-30T12:30:00Z</wsu:Created>
    </wsse:UsernameToken>
  </wsse:Security>
</soapenv:Header>"""
    )
    add_body(
        doc,
        "Tuy nhiên, để triệt tiêu tận gốc lỗ hổng XXE và XML Bomb ở tầng phân tích cú pháp, ứng dụng SOAP bắt buộc phải cấu hình phòng vệ chủ động theo 3 bước: (1) Từ chối ngay lập tức mọi thông điệp chứa khai báo <!DOCTYPE hoặc <!ENTITY trước khi đưa vào parser; (2) Khởi tạo XML Parser với các cờ an toàn tuyệt đối (trong Python lxml: resolve_entities=False, load_dtd=False, no_network=True, huge_tree=False); và (3) Áp dụng Positive Security bằng cách kiểm tra hợp lệ toàn bộ cây XML theo lược đồ XSD nghiêm ngặt (XMLSchema.assertValid) có giới hạn biểu thức chính quy (xs:pattern) cho từng trường dữ liệu."
    )

    add_h3(doc, "4.4.2. Bảo mật đặc thù cho RESTful API: Chuẩn hóa JWT, RBAC, DTO và Prepared Statements")
    add_bullet(doc, "Chuẩn hóa xác thực JWT & OAuth 2.0: ", "Luôn truyền JWT qua header Authorization: Bearer <token> trên kênh HTTPS; tuyệt đối không chấp nhận 'alg: none' bằng cách cố định tham số algorithms: ['HS256'] (hoặc RS256) khi gọi jwt.verify(). Khóa bí mật HMAC phải có độ dài tối thiểu 256-bit sinh ngẫu nhiên và lưu qua biến môi trường/Secrets Manager. Rút ngắn thời hạn Access Token (15 phút), kiểm tra chặt iss/exp/jti và duy trì bảng thu hồi token khi đăng xuất kết hợp cơ chế Account Lockout sau 5 lần đăng nhập sai.")
    add_bullet(doc, "Chống BOLA bằng kiểm tra sở hữu RBAC/ABAC tập trung: ", "Mọi thao tác truy xuất tài nguyên theo ID bắt buộc thực hiện truy vấn kiểm tra quyền sở hữu ở tầng server (tx.owner_id === req.user.id || req.user.role === 'admin'), đồng thời ưu tiên sử dụng UUID v4 ngẫu nhiên (public_id) thay cho ID số nguyên tuần tự dễ đoán.")
    add_bullet(doc, "Chống Mass Assignment bằng DTO Whitelist: ", "Tuyệt đối không truyền thẳng req.body vào câu lệnh SQL hoặc ORM. Sử dụng lớp xác thực lược đồ (như Joi với tùy chọn allowUnknown: false) để chỉ định danh sách trắng chính xác các trường được phép chỉnh sửa (full_name, email, phone) và trả về HTTP 400 kèm cảnh báo nếu xuất hiện trường nhạy cảm (role, balance).")
    add_bullet(doc, "Chống SQL/NoSQL Injection bằng Parameterized Queries: ", "Tách biệt hoàn toàn mã lệnh SQL và dữ liệu đầu vào thông qua Prepared Statements (db.prepare('SELECT ... WHERE username = ?').get(username)), đảm bảo mọi ký tự đặc biệt đều được xử lý như dữ liệu thuần túy.")

    add_table(
        doc,
        ["Nhóm lỗ hổng / Rủi ro", "Khả năng chặn của WAF (Tầng biên)", "Biện pháp bắt buộc tại Secure Coding (Tầng ứng dụng)"],
        [
            ["XXE & XML Bomb (SOAP)", "Chặn tốt qua ModSecurity Rule 999100/999101 (403) + Body Size Limit (413).", "Tắt hoàn toàn DTD/External Entity (resolve_entities=False, huge_tree=False) + XSD Schema Validation."],
            ["SQL Injection (REST API)", "Chặn tốt chữ ký phổ biến qua OWASP CRS 942xxx (403).", "Sử dụng Parameterized Query / Prepared Statement vô hiệu hóa 100% biến thể Injection."],
            ["API Brute-force (API4)", "Chặn tốt theo IP qua Nginx Rate Limiting limit_req (429).", "Khóa tạm thời tài khoản (Account Lockout 423) sau 5 lần sai + băm mật khẩu bcrypt/Argon2."],
            ["JWT Forgery (API2)", "KHÔNG tự chặn được payload JWT hợp lệ cú pháp Base64.", "Bắt buộc xử lý ở App: Whitelist algorithms=['HS256'], Secret >= 256-bit, check iss/exp & jti blacklist."],
            ["BOLA / IDOR (API1)", "KHÔNG tự chặn được (Request có JWT hợp lệ và không chứa mã độc).", "Bắt buộc xử lý ở App: Kiểm tra quyền sở hữu (owner_id === req.user.id) + dùng UUID."],
            ["Mass Assignment (API3)", "KHÔNG tự chặn được (JSON hợp lệ về cú pháp HTTP).", "Bắt buộc xử lý ở App: DTO Whitelist (Joi allowUnknown: false) từ chối các trường cấm."],
        ],
        col_widths_cm=[3.4, 5.6, 6.8],
        caption="Bảng 4.2. Phân định vai trò phòng thủ giữa WAF tầng biên và Secure Coding tầng ứng dụng",
    )

    add_h2(doc, "4.5. Bảo mật tầng giám sát: Structured Logging, SIEM Correlation Rules và Ứng phó sự cố")
    add_body(
        doc,
        "Trong mô hình trung tâm điều hành an ninh mạng (SOC), khả năng quan sát (Visibility) quyết định tốc độ phát hiện và cô lập sự cố. Thay vì ghi log dạng văn bản tự do khó phân tích, toàn bộ các thành phần trong hệ thống PayHub phải xuất nhật ký dạng JSON một dòng (NDJSON / JSONL) tuân theo lược đồ thống nhất gồm các trường chuẩn: timestamp (ISO-8601), service, level, src_ip, user_id, method, uri_path, status, event_type, security_mode và detail."
    )
    add_body(
        doc,
        "Ba luồng dữ liệu nhật ký (Nginx Edge Access Log, ModSecurity WAF Audit Log và REST/SOAP Application Security Log) được thu thập đồng thời qua Filebeat hoặc Splunk Universal Forwarder về máy chủ SIEM. Tại đây, bộ máy tương quan (Correlation Engine) thực thi liên tục các quy tắc phát hiện theo thời gian thực (SPL / Detection Rules) để ghép nối các sự kiện rời rạc thành cảnh báo có ngữ cảnh – ví dụ đếm số mã lỗi 403/404 trên /api/transactions/* của cùng một user_id trong 60 giây để phát hiện hành vi quét BOLA ngay cả khi WAF không chặn. Bảng 4.3 tổng hợp 6 quy tắc phát hiện chuẩn hóa cho hệ thống PayHub."
    )

    add_table(
        doc,
        ["Mã Rule", "Tên Detection Rule", "OWASP", "Điều kiện tương quan (Correlation Logic)", "Mức độ"],
        [
            ["RULE-01", "API_Brute_Force", "API4", ">= 8 sự kiện 401/423/429 từ cùng src_ip trên /api/auth/login trong 1 phút.", "HIGH"],
            ["RULE-02", "BOLA_ID_Enumeration", "API1", ">= 5 URI /api/transactions/* khác nhau trả về 403/404 hoặc lộ dữ liệu trong 1 phút.", "HIGH"],
            ["RULE-03", "Mass_Assignment_Attempt", "API3", "Xuất hiện sự kiện MASS_ASSIGNMENT_ATTEMPT\nhoặc truyền trường cấm (role, balance).", "HIGH"],
            ["RULE-04", "JWT_Forgery_Bypass", "API2", "Ghi nhận JWT_ALG_NONE_ACCEPTED,\nJWT_ALG_MISMATCH hoặc\nJWT_INVALID_SIGNATURE.", "CRITICAL"],
            ["RULE-05", "XXE_XML_Bomb_Attack", "API8 / 4", "Khớp ModSecurity Rule 999100/999101 hoặc App ghi XXE/XML_BOMB_BLOCKED.", "CRITICAL"],
            ["RULE-06", "SQL_Injection_Attack", "API8", "Khớp OWASP CRS 942100 hoặc App ghi nhận\nSQLI_NEUTRALIZED_BY_PARAM_QUERY.", "HIGH"],
        ],
        col_widths_cm=[1.9, 4.5, 1.9, 5.2, 2.3],
        caption="Bảng 4.3. Bộ 6 quy tắc tương quan phát hiện tấn công thời gian thực trên SIEM",
    )
    add_body(
        doc,
        "Quy trình ứng phó sự cố chuẩn (Incident Response) gồm 4 pha: (1) Phát hiện & Phân loại mức độ (CRITICAL/HIGH/MEDIUM) dựa trên Dashboard SIEM; (2) Ngăn chặn tức thì (Containment) như thu hồi jti token, khóa tài khoản bị tấn công, chặn IP tại Gateway hoặc bật chế độ WAF Blocking; (3) Khắc phục triệt để (Eradication & Recovery) bằng cách vá lỗ hổng mã nguồn và kiểm thử hồi quy; và (4) Rút kinh nghiệm (Lessons Learned) cập nhật thêm luật CRS/SPL mới."
    )
