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


def build_chapter_1(doc):
    add_chapter_title(doc, "CHƯƠNG 1: TỔNG QUAN ĐỀ TÀI")

    add_h2(doc, "1.1. Đặt vấn đề và bối cảnh bùng nổ Web Service / API")
    add_body(
        doc,
        "Trong kỷ nguyên chuyển đổi số và kiến trúc phần mềm phân tán, Web Service và các giao diện lập trình ứng dụng (API) đã trở thành xương sống kết nối mọi hệ thống công nghệ thông tin hiện đại. Từ các cổng thanh toán điện tử, ứng dụng ngân hàng số, nền tảng thương mại điện tử cho đến hệ thống Internet vạn vật (IoT) và microservices đám mây, gần như toàn bộ dữ liệu nghiệp vụ đều được trao đổi liên tục thông qua các dịch vụ web trên nền giao thức HTTP/HTTPS."
    )
    add_body(
        doc,
        "Theo các báo cáo an ninh mạng gần đây, lưu lượng API hiện chiếm tỷ trọng áp đảo trong tổng lưu lượng web toàn cầu, kéo theo sự gia tăng đột biến của các cuộc tấn công nhắm trực tiếp vào tầng dịch vụ thay vì chỉ khai thác giao diện người dùng truyền thống. Đặc thù của Web Service là phơi bày trực tiếp các điểm cuối (endpoints), cấu trúc dữ liệu (XML/JSON/Protobuf) và cơ chế xác thực phi trạng thái (JWT/OAuth 2.0) ra môi trường Internet. Chỉ một sai sót nhỏ trong cấu hình bộ phân tích cú pháp XML, kiểm tra quyền sở hữu đối tượng (BOLA) hay xác minh chữ ký token có thể dẫn đến rò rỉ dữ liệu tài chính quy mô lớn, chiếm quyền quản trị hệ thống hoặc làm tê liệt dịch vụ (DoS)."
    )
    add_body(
        doc,
        "Thực tế đó đặt ra yêu cầu cấp thiết: nghiên cứu bảo mật Web Service không thể dừng lại ở mức liệt kê khái niệm lý thuyết hoặc cài cắm các lỗ hổng web truyền thống rời rạc, mà phải tiếp cận một cách hệ thống theo chuẩn OWASP API Security Top 10 (2023), kết hợp phòng thủ nhiều lớp (Defense-in-Depth) từ tầng biên tới tầng mã nguồn và giám sát phát hiện tấn công theo thời gian thực qua SIEM."
    )

    add_h2(doc, "1.2. Kế thừa bài mẫu Nhóm 18 và định hướng nâng tầm đề tài")
    add_body(
        doc,
        "Quá trình khảo sát tài liệu tham khảo là Báo cáo tiểu luận của Nhóm 18 (học phần An ninh mạng) cho thấy bài mẫu đã xây dựng được nền tảng lý thuyết mạch lạc từ Kiến trúc hướng dịch vụ (SOA) đến hai mô hình phổ biến là SOAP và RESTful API, đồng thời tự phát triển ứng dụng minh họa bằng Node.js/Express + React + SQLite. Tuy nhiên, để đáp ứng chiều sâu kỹ thuật và khắc phục các khoảng trống còn tồn tại, nhóm đã phân tích và thiết kế lộ trình nâng cấp toàn diện như Bảng 1.1."
    )

    add_table(
        doc,
        ["Khía cạnh đánh giá", "Điểm mạnh kế thừa từ bài mẫu Nhóm 18", "Khoảng trống cần khắc phục & Nâng cấp trong đề tài mới"],
        [
            [
                "Khung lý thuyết kiến trúc",
                "Trình bày rõ ràng tiến trình từ SOA sang SOAP (XML, WSDL, UDDI) và RESTful (HTTP, JSON, OpenAPI) kèm bảng so sánh trực quan.",
                "Mở rộng bổ sung hai chuẩn API hiện đại phổ biến trong Microservices là GraphQL và gRPC (HTTP/2, Protocol Buffers), lập bảng so sánh đa chiều 4 mô hình.",
            ],
            [
                "Chuẩn phân loại lỗ hổng",
                "Đề cập được các nguyên tắc bảo mật nền tảng: TLS/HTTPS, toàn vẹn dữ liệu, kiểm soát đầu vào/đầu ra và phòng thủ nhiều lớp.",
                "Chuẩn hóa toàn bộ phân tích mối đe dọa theo khung chuyên biệt OWASP API Security Top 10 (2023) thay vì chỉ dừng ở 4 lỗi web giao diện cơ bản.",
            ],
            [
                "Liên kết Lý thuyết – Demo",
                "Có ứng dụng thực nghiệm tự viết thay vì chỉ trình bày lý thuyết suông.",
                "Xóa bỏ độ vênh giữa lý thuyết và thực nghiệm: triển khai trực tiếp tấn công đặc thù SOAP/XML (XXE, XML Bomb) và REST API (JWT, BOLA, Mass Assignment, SQLi, Brute-force).",
            ],
            [
                "Phòng thủ & Giám sát thực tế",
                "Đưa ra được sơ đồ phòng thủ nhiều lớp gồm WAF, API Gateway, Rate Limiting và SIEM trong phần lý thuyết.",
                "Triển khai chạy thật toàn bộ 3 tầng phòng thủ: Edge Gateway HTTPS TLS 1.2/1.3 + ModSecurity OWASP CRS + Rate Limiting + Vá mã nguồn + SIEM Dashboard thời gian thực.",
            ],
            [
                "Độ nhất quán kỹ thuật & Hình thức",
                "Bố cục báo cáo rõ ràng, có phần phân công và tài liệu tham khảo.",
                "Khắc phục triệt để lỗi đánh số lệch chương ở Mục 1.3, lỗi dùng session cookie connect.sid mâu thuẫn với JWT và đảm bảo mã lỗi không dính nhầm middleware bảo vệ.",
            ],
        ],
        col_widths_cm=[3.2, 5.6, 7.0],
        caption="Bảng 1.1. Đánh giá kế thừa bài mẫu Nhóm 18 và các điểm nâng cấp trọng tâm",
    )

    add_body(
        doc,
        "Từ bảng phân tích trên, đề tài mới được phát triển xoay quanh 4 trục chiến lược cốt lõi: (1) Chuẩn hóa lý thuyết theo hệ sinh thái API hiện đại (SOAP, REST, GraphQL, gRPC) và OWASP API Top 10 (2023); (2) Thực nghiệm Red Team đúng bản chất dịch vụ web với 6 kịch bản khai thác đặc thù; (3) Triển khai phòng thủ nhiều lớp thực chiến trên kiến trúc đa vùng mạng (Edge WAF/Gateway, Application Secure Coding, Data Layer); và (4) Giám sát SOC/SIEM kèm đánh giá định lượng Trước – Sau."
    )

    add_h2(doc, "1.3. Mục tiêu và phạm vi nghiên cứu")
    add_body(
        doc,
        "Mục tiêu tổng quát của tiểu luận là phân tích toàn diện kiến trúc, bề mặt tấn công, cơ chế phòng thủ và phương pháp giám sát an toàn thông tin cho các Web Service hiện đại thông qua mô hình thực nghiệm khép kín Red Team – Blue Team – SOC. Các mục tiêu cụ thể được phân bổ đồng bộ theo từng chương như sau:"
    )
    add_bullet(doc, "Chương 1 (Tổng quan đề tài): ", "Xác định bối cảnh, bài toán bảo mật Web Service, đánh giá kế thừa từ bài mẫu Nhóm 18 và thiết lập phương pháp nghiên cứu thực nghiệm.")
    add_bullet(doc, "Chương 2 (Kiến trúc dịch vụ và các loại Web Service): ", "Hệ thống hóa nền tảng từ SOA đến Microservices/API Gateway, phân tích cấu trúc SOAP/XML, RESTful API, mở rộng sang GraphQL và gRPC, đồng thời so sánh đa chiều 4 mô hình.")
    add_bullet(doc, "Chương 3 (Rủi ro và các kỹ thuật tấn công Web Service): ", "Áp dụng khung OWASP API Security Top 10 (2023) để phân tích sâu cơ chế khai thác XXE, XML Bomb, JWT Forgery, BOLA, Mass Assignment, SQL/NoSQL Injection và Brute-force.")
    add_bullet(doc, "Chương 4 (Nguyên tắc và cơ chế bảo mật nhiều lớp): ", "Trình bày chiến lược Defense-in-Depth 5 tầng gồm TLS 1.2/1.3, API Gateway/Rate Limiting, ModSecurity WAF (OWASP CRS), WS-Security/XSD, chuẩn hóa JWT/RBAC/DTO và SIEM Correlation Rules.")
    add_bullet(doc, "Chương 5 (Triển khai thực nghiệm và đánh giá kết quả): ", "Xây dựng và vận hành hoàn chỉnh hệ thống Lab PayHub (hỗ trợ cả Docker Compose và Local Dual-Runtime), thực nghiệm tấn công và vá lỗi toàn bộ 6 kịch bản, thu thập log vào SIEM Dashboard và lập Ma trận đánh giá Trước – Sau.")

    add_h2(doc, "1.4. Phương pháp nghiên cứu và mô hình thực nghiệm Red – Blue – SOC")
    add_body(
        doc,
        "Nhóm sử dụng kết hợp phương pháp nghiên cứu lý thuyết chuẩn hóa (tham chiếu đặc tả W3C, RFC 7519, OpenAPI 3.0, OWASP API Top 10 2023, OWASP CRS) với phương pháp thực nghiệm đối chứng (Before – After Controlled Experiment). Mỗi kịch bản đều đi qua quy trình khép kín 4 bước: (1) Thiết lập hệ thống PayHub ở chế độ Vulnerable (WAF ở chế độ DetectionOnly) và khai thác thành công lỗ hổng; (2) Thu thập dấu vết tấn công qua log tập trung; (3) Kích hoạt chế độ Patched ở tầng ứng dụng kết hợp bật ModSecurity WAF (SecRuleEngine On) và Rate Limiting ở tầng biên; (4) Tái chạy đúng chuỗi tấn công (kèm kiểm thử đi xuyên WAF) để chứng minh hệ thống chặn hoàn toàn nhưng vẫn duy trì 100% nghiệp vụ hợp lệ."
    )

    add_figure(
        doc,
        DIAG_DIR / "fig1_1_research_scope.png",
        "Hình 1.1. Sơ đồ tổng quan phạm vi nghiên cứu theo 4 trục chiến lược và mô hình PayHub Lab",
        width_cm=15.4,
    )

    add_h2(doc, "1.5. Bố cục báo cáo")
    add_body(
        doc,
        "Ngoài phần mở đầu (Trang bìa, Lời cảm ơn, Mục lục, Phân chia công việc & RACI) và phần kết (Tài liệu tham khảo, Phụ lục hướng dẫn triển khai Lab), nội dung chính của báo cáo được tổ chức thành 5 chương thống nhất hoàn toàn với mục lục và mục tiêu đã đề ra ở Mục 1.3."
    )


def build_chapter_2(doc):
    add_chapter_title(doc, "CHƯƠNG 2: KIẾN TRÚC DỊCH VỤ VÀ CÁC LOẠI WEB SERVICE")

    add_h2(doc, "2.1. Từ Kiến trúc hướng dịch vụ (SOA) đến Microservices và API Gateway")
    add_h3(doc, "2.1.1. Khái niệm và đối tượng trong hệ thống SOA")
    add_body(
        doc,
        "Kiến trúc hướng dịch vụ (SOA – Service-Oriented Architecture) là phong cách thiết kế hệ thống thông tin doanh nghiệp trong đó các chức năng nghiệp vụ được đóng gói thành những mô-đun dịch vụ độc lập, kết nối lỏng lẻo (loose coupling) và giao tiếp với nhau qua mạng thông qua các giao diện chuẩn hóa. SOA ra đời nhằm giải quyết các nhược điểm của kiến trúc nguyên khối (monolithic) như độ phức tạp cao, khó mở rộng từng phần, phụ thuộc chặt vào một ngôn ngữ hoặc nền tảng duy nhất."
    )
    add_body(
        doc,
        "Một hệ thống SOA chuẩn thường gồm bốn vai trò chính: (1) Service Provider – nhà cung cấp, triển khai và duy trì dịch vụ nghiệp vụ; (2) Service Consumer – ứng dụng khách hàng hoặc hệ thống khác gọi sử dụng dịch vụ; (3) Service Registry – kho danh bạ lưu trữ thông tin mô tả và địa chỉ định vị dịch vụ; và (4) Service Broker (hoặc Enterprise Service Bus – ESB) – thành phần trung gian đảm nhiệm định tuyến thông điệp, chuyển đổi giao thức, xác thực và điều phối luồng nghiệp vụ."
    )

    add_h3(doc, "2.1.2. Đặc điểm và nguyên tắc xây dựng hệ thống SOA")
    add_bullet(doc, "Kết nối lỏng lẻo (Loose Coupling): ", "Giảm tối đa sự phụ thuộc nội tại giữa bên gọi và bên cung cấp; mọi tương tác đi qua hợp đồng giao diện (service contract) ổn định.")
    add_bullet(doc, "Tái sử dụng dịch vụ (Reusability): ", "Các dịch vụ được thiết kế theo hướng chức năng dùng chung (như xác thực, thanh toán, tra cứu hóa đơn) để nhiều ứng dụng cùng khai thác lại.")
    add_bullet(doc, "Tách biệt thực thi và giao tiếp (Abstraction): ", "Che giấu hoàn toàn cấu trúc dữ liệu nội bộ và thuật toán xử lý bên trong; bên ngoài chỉ thấy lược đồ vào/ra chuẩn.")
    add_bullet(doc, "Tự chủ và chia sẻ lược đồ (Autonomy & Shared Schema): ", "Mỗi dịch vụ tự quản lý tài nguyên vận hành của mình nhưng chia sẻ thống nhất chuẩn dữ liệu như XML Schema (XSD) hoặc JSON Schema.")
    add_bullet(doc, "Tương thích dựa trên chính sách (Policy Compatibility): ", "Mọi yêu cầu bảo mật, chất lượng dịch vụ (QoS) được công bố minh bạch để các bên tuân thủ trước khi liên kết.")

    add_h3(doc, "2.1.3. Sáu mô hình triển khai SOA và tiến hóa sang Microservices / API Gateway")
    add_body(
        doc,
        "Trong lịch sử phát triển kiến trúc hướng dịch vụ, các hệ thống doanh nghiệp đã trải qua nhiều mô hình triển khai khác nhau trước khi hội tụ về kiến trúc Microservices hiện đại:"
    )
    add_bullet(doc, "1) Mô hình Service Registry: ", "Dựa trên danh bạ tập trung (UDDI) để công bố và định vị dịch vụ tĩnh hoặc động qua tệp WSDL.")
    add_bullet(doc, "2) Mô hình Service Broker: ", "Sử dụng thành phần trung gian đảm nhiệm định tuyến thông điệp theo nội dung, chuyển đổi định dạng và ghi nhận nhật ký truy cập; phiên bản phân tán đặt Broker cục bộ ở từng nền tảng để tránh nghẽn cổ chai.")
    add_bullet(doc, "3) Mô hình Enterprise Service Bus (ESB): ", "Chuẩn hóa giao tiếp đa giao thức qua một bus thông điệp trung tâm, hỗ trợ điều phối quy trình (orchestration) và bảo mật tập trung, nhưng dễ trở thành điểm nghẽn đơn (Single Point of Failure) và cồng kềnh khi mở rộng ngang.")
    add_bullet(doc, "4) Mô hình Microservices: ", "Chia nhỏ hệ thống thành các dịch vụ độc lập chuyên biệt, mỗi dịch vụ sở hữu cơ sở dữ liệu riêng (Database-per-Service), triển khai trên container và giao tiếp gọn nhẹ qua HTTP/REST hoặc gRPC theo triết lý “smart endpoints and dumb pipes”.")
    add_bullet(doc, "5) Mô hình API Gateway: ", "Đặt một lớp cổng duy nhất ở biên mạng làm đại diện cho toàn bộ hệ thống backend, thực hiện các tác vụ cắt ngang (TLS termination, xác thực JWT/OAuth 2.0, Rate Limiting, WAF, Caching và Routing).")
    add_bullet(doc, "6) Mô hình Hybrid / Cloud-Native: ", "Kết hợp container Microservices, API Gateway ở tầng biên (North–South traffic) và Service Mesh (Envoy/Istio với mTLS tự động) quản lý giao tiếp nội bộ (East–West traffic).")

    add_h2(doc, "2.2. SOAP Web Service")
    add_h3(doc, "2.2.1. Khái niệm và cơ chế Publish – Find – Bind")
    add_body(
        doc,
        "SOAP (Simple Object Access Protocol) là giao thức truyền thông điệp có cấu trúc do tổ chức W3C chuẩn hóa, sử dụng hoàn toàn định dạng XML để trao đổi dữ liệu giữa các ứng dụng phân tán qua các giao thức tầng ứng dụng như HTTP, HTTPS hoặc SMTP. Hệ sinh thái SOAP truyền thống vận hành dựa trên bộ ba XML – WSDL – UDDI tuân theo chu trình Publish – Find – Bind minh họa tại Hình 2.1."
    )

    add_figure(
        doc,
        DIAG_DIR / "fig2_1_publish_find_bind.png",
        "Hình 2.1. Sơ đồ quy trình Publish – Find – Bind trong mô hình Web Service truyền thống",
        width_cm=14.6,
    )

    add_bullet(doc, "Publish (Đăng ký): ", "Service Provider mô tả chi tiết các hàm, tham số, kiểu dữ liệu và endpoint của dịch vụ bằng tệp WSDL rồi công bố lên kho đăng ký UDDI.")
    add_bullet(doc, "Find (Tìm kiếm): ", "Service Consumer truy vấn UDDI (hoặc nhận trực tiếp tệp WSDL từ đối tác) để khám phá hợp đồng giao tiếp của dịch vụ.")
    add_bullet(doc, "Bind (Liên kết & Thực thi): ", "Client tạo gói tin SOAP Envelope đúng chuẩn WSDL và gửi qua HTTP/HTTPS tới Service Provider để nhận phản hồi XML tương ứng.")

    add_h3(doc, "2.2.2. Cấu trúc thông điệp SOAP Envelope, WSDL và UDDI")
    add_body(
        doc,
        "Mỗi thông điệp SOAP là một tài liệu XML hợp lệ gồm các phần tử bắt buộc và tùy chọn sau: (1) <soapenv:Envelope> là thẻ gốc định nghĩa không gian tên SOAP; (2) <soapenv:Header> (tùy chọn) chứa siêu dữ liệu như thông tin xác thực WS-Security, chữ ký XML, định tuyến hoặc ngữ cảnh giao dịch; (3) <soapenv:Body> (bắt buộc) chứa dữ liệu nghiệp vụ của lời gọi hàm hoặc kết quả trả về; và (4) <soapenv:Fault> nằm bên trong Body dùng để báo lỗi chuẩn hóa gồm <faultcode> và <faultstring>."
    )

    add_code_block(
        doc,
        "Ví dụ 2.1. Cấu trúc gói tin SOAP Request tra cứu hóa đơn trên PayHub Partner Gateway",
        """<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"
                  xmlns:pay="http://payhub.vn/partner/soap">
  <soapenv:Header/>
  <soapenv:Body>
    <pay:GetInvoiceRequest>
      <pay:partnerCode>BANK_VN_01</pay:partnerCode>
      <pay:invoiceId>INV-2026-001</pay:invoiceId>
    </pay:GetInvoiceRequest>
  </soapenv:Body>
</soapenv:Envelope>"""
    )

    add_body(
        doc,
        "Ngôn ngữ mô tả dịch vụ WSDL (Web Services Description Language) đóng vai trò hợp đồng kỹ thuật chặt chẽ dựa trên XML Schema (XSD), quy định rõ năm thành phần cấu trúc chính: (1) <types> định nghĩa kiểu dữ liệu XSD; (2) <message> mô tả dữ liệu đầu vào/đầu ra của từng thao tác; (3) <portType> gom nhóm các thao tác trừu tượng (<operation>); (4) <binding> ánh xạ giao thức truyền tải (thường là SOAP/HTTP style document-literal); và (5) <service> công bố địa chỉ URL thực tế (<soap:address>). Ngoài ra, chuẩn XML phân biệt rõ tài liệu hợp khuôn định (Well-formed XML – đúng cú pháp thẻ đóng/mở và một thẻ gốc duy nhất) và tài liệu hợp lệ (Valid XML – tuân thủ nghiêm ngặt XSD Schema). Trong thực tế doanh nghiệp (ngân hàng, bảo hiểm, chính phủ điện tử), tính nghiêm ngặt của WSDL/XSD kết hợp chuẩn bảo mật WS-Security là lý do SOAP vẫn tiếp tục tồn tại song song với RESTful API."
    )

    add_table(
        doc,
        ["Thành phần SOAP/XML", "Vai trò kỹ thuật", "Ưu điểm", "Hạn chế & Lưu ý bảo mật"],
        [
            ["XML 1.0 & XSD", "Biểu diễn dữ liệu có cấu trúc & kiểm tra ràng buộc kiểu.", "Độc lập nền tảng, hỗ trợ Schema chặt (regex, kiểu số, độ dài).", "Dung lượng lớn, parse chậm; rủi ro XXE & XML Bomb nếu bật DTD."],
            ["SOAP Envelope", "Đóng gói Header (WS-Security) + Body + Fault.", "Mở rộng linh hoạt qua Header, báo lỗi chuẩn hóa.", "Độ trễ cao hơn JSON do chi phí tuần tự hóa XML."],
            ["WSDL 1.1 / 2.0", "Hợp đồng giao diện dịch vụ giúp sinh stub tự động.", "Chuẩn hóa tuyệt đối giữa Provider và Consumer.", "Lộ thông tin cấu trúc hàm nếu công khai không kiểm soát (?wsdl)."],
            ["UDDI", "Sổ đăng ký & tra cứu dịch vụ phân tán gắn UUID.", "Hỗ trợ khám phá dịch vụ động trong hệ thống lớn.", "Ít dùng trong kiến trúc Cloud hiện đại (thay bằng Service Registry)."],
        ],
        col_widths_cm=[3.2, 4.0, 4.2, 4.4],
        caption="Bảng 2.1a. Tổng hợp các thành phần cốt lõi trong hệ sinh thái SOAP Web Service",
    )

    add_h2(doc, "2.3. RESTful Web Service")
    add_h3(doc, "2.3.1. Sáu nguyên tắc kiến trúc REST và ngữ nghĩa HTTP")
    add_body(
        doc,
        "REST (Representational State Transfer) được Roy Fielding đề xuất năm 2000 không phải là một giao thức cứng nhắc mà là một phong cách kiến trúc khai thác trực tiếp ngữ nghĩa gốc của giao thức HTTP. Một Web Service tuân thủ các ràng buộc REST được gọi là RESTful API, xoay quanh khái niệm tài nguyên (Resource) được định danh duy nhất bởi URI và thao tác thông qua 6 nguyên tắc cốt lõi:"
    )
    add_bullet(doc, "Client–Server: ", "Tách biệt rạch ròi giao diện người dùng và bộ máy lưu trữ/xử lý phía máy chủ, giúp hai bên phát triển độc lập.")
    add_bullet(doc, "Stateless (Phi trạng thái): ", "Mỗi HTTP Request phải tự chứa đầy đủ ngữ cảnh xác thực (thường qua header Authorization: Bearer <JWT>) và tham số xử lý; server không lưu session trạng thái phiên trên bộ nhớ.")
    add_bullet(doc, "Cacheable (Lưu đệm): ", "Phản hồi HTTP có thể gắn header Cache-Control/ETag cho phép client hoặc proxy lưu tạm nhằm tối ưu độ trễ và giảm tải.")
    add_bullet(doc, "Uniform Interface (Giao diện thống nhất): ", "Thao tác CRUD được ánh xạ nhất quán sang các HTTP Method chuẩn (GET đọc, POST tạo mới, PUT/PATCH cập nhật, DELETE xóa) cùng mã trạng thái HTTP chuẩn (200, 201, 400, 401, 403, 404, 429, 500).")
    add_bullet(doc, "Layered System (Hệ thống phân lớp): ", "Client không cần biết đang giao tiếp trực tiếp với server gốc hay qua lớp trung gian như Load Balancer, API Gateway hoặc WAF.")
    add_bullet(doc, "Code on Demand (Tùy chọn): ", "Server có thể mở rộng tính năng phía client bằng cách trả về mã thực thi khi cần thiết.")

    add_h3(doc, "2.3.2. Định dạng JSON và đặc tả OpenAPI 3.0 / Swagger")
    add_body(
        doc,
        "Thay vì gói tin XML rườm rà, RESTful API hiện đại ưu tiên sử dụng JSON (JavaScript Object Notation) nhờ cú pháp key–value gọn nhẹ, kích thước tải nhỏ, tốc độ phân tích (parsing) nhanh và tương thích tự nhiên với trình duyệt web cũng như ứng dụng di động. Tuy nhiên, do JSON bản thân không có cơ chế định nghĩa kiểu dữ liệu chặt như XSD, hệ sinh thái REST sử dụng đặc tả OpenAPI Specification (OAS 3.0/3.1 viết bằng YAML/JSON) cùng các công cụ như Swagger UI, Redoc, Postman để mô tả hợp đồng API, sinh tài liệu tương tác và kết hợp JSON Schema (hoặc thư viện Joi, Ajv, Zod) để kiểm tra chặt đầu vào tại tầng ứng dụng."
    )
    add_body(
        doc,
        "Bên cạnh đó, để đáp ứng khả năng mở rộng trong kiến trúc Microservices, hệ thống RESTful hiện đại kết hợp chặt chẽ giữa API Gateway (làm điểm vào duy nhất xử lý định tuyến, xác thực JWT, Rate Limiting, Caching) và Service Registry (danh bạ động như Consul/Eureka tự động đăng ký IP/Port và kiểm tra sức khỏe health-check các instance backend)."
    )

    add_table(
        doc,
        ["HTTP Method", "Ý nghĩa CRUD trên Tài nguyên", "Tính Idempotent", "Mã trạng thái HTTP phổ biến"],
        [
            ["GET", "Truy xuất danh sách hoặc chi tiết tài nguyên (không đổi trạng thái).", "Có", "200 OK, 401 Unauthorized, 403 Forbidden, 404 Not Found"],
            ["POST", "Tạo mới tài nguyên hoặc thực thi hành động nghiệp vụ (chuyển tiền, login).", "Không", "200 OK, 201 Created, 400 Bad Request, 429 Too Many Requests"],
            ["PUT", "Cập nhật/thay thế toàn bộ hoặc tập thuộc tính tài nguyên.", "Có", "200 OK, 400 Bad Request, 403 Forbidden, 404 Not Found"],
            ["PATCH", "Cập nhật cục bộ một số trường của tài nguyên.", "Không/Tùy thiết kế", "200 OK, 400 Bad Request, 422 Unprocessable Entity"],
            ["DELETE", "Xóa tài nguyên theo định danh URI.", "Có", "200 OK, 204 No Content, 403 Forbidden, 404 Not Found"],
        ],
        col_widths_cm=[2.6, 5.2, 2.6, 5.4],
        caption="Bảng 2.1b. Ánh xạ ngữ nghĩa HTTP Methods và Status Codes chuẩn trong RESTful API",
    )

    add_h2(doc, "2.4. Mở rộng hiện đại: GraphQL và gRPC")
    add_body(
        doc,
        "Khi các hệ thống Microservices phát triển với hàng trăm dịch vụ nội bộ và giao diện di động đòi hỏi tối ưu băng thông tối đa, hai mô hình dịch vụ thế hệ mới là GraphQL và gRPC đã ra đời để khắc phục những hạn chế cố hữu của REST truyền thống."
    )

    add_h3(doc, "2.4.1. GraphQL – Ngôn ngữ truy vấn API hướng Client")
    add_body(
        doc,
        "GraphQL (do Meta phát triển năm 2012 và mã nguồn mở năm 2015) là ngôn ngữ truy vấn và môi trường thực thi (runtime) cho API hoạt động thường qua một điểm cuối HTTP POST duy nhất (ví dụ /graphql). Khác với REST nơi server quyết định cấu trúc JSON trả về tại mỗi endpoint, GraphQL cho phép client khai báo chính xác các trường dữ liệu cần lấy thông qua Schema định kiểu mạnh (SDL – Schema Definition Language) gồm ba thao tác: Query (đọc), Mutation (ghi/thay đổi) và Subscription (cập nhật thời gian thực qua WebSocket)."
    )
    add_body(
        doc,
        "Ưu điểm lớn nhất của GraphQL là giải quyết triệt để bài toán Over-fetching (trả thừa dữ liệu không dùng) và Under-fetching (phải gọi nhiều API nối tiếp nhau cho một màn hình). Tuy nhiên, về góc độ an ninh mạng, GraphQL mở ra các bề mặt tấn công mới: lộ toàn bộ cấu trúc hệ thống qua tính năng Introspection (__schema), tấn công từ chối dịch vụ bằng truy vấn lồng sâu đệ quy (Deeply Nested Query DoS), Alias Batching vượt qua cơ chế Rate Limiting truyền thống theo số HTTP request, và lỗ hổng phân quyền ở mức từng trường dữ liệu (Field-level Authorization)."
    )

    add_h3(doc, "2.4.2. gRPC – Truyền thông hiệu năng cao trên HTTP/2 và Protobuf")
    add_body(
        doc,
        "gRPC (Google Remote Procedure Call) là framework RPC mã nguồn mở hiệu năng cao, được thiết kế tối ưu cho giao tiếp liên dịch vụ (East–West traffic) trong kiến trúc Microservices. gRPC sử dụng giao thức truyền tải HTTP/2 hỗ trợ ghép kênh đa luồng (multiplexing) trên một kết nối TCP duy nhất, nén header (HPACK) và hỗ trợ sẵn 4 mô hình truyền thông: Unary RPC, Server Streaming, Client Streaming và Bidirectional Streaming."
    )
    add_body(
        doc,
        "Dữ liệu trong gRPC được tuần tự hóa dưới dạng nhị phân bằng Protocol Buffers (Protobuf) dựa trên tệp hợp đồng .proto, giúp giảm kích thước gói tin từ 3 đến 10 lần và tốc độ giải mã nhanh hơn nhiều so với JSON/XML dạng văn bản. Tuy nhiên, định dạng nhị phân khiến các WAF dựa trên chữ ký văn bản HTTP/1.1 truyền thống khó đọc và kiểm tra sâu nội dung gói tin gRPC; đồng thời việc bật gRPC Server Reflection trên môi trường production có thể làm lộ toàn bộ danh sách service và kiểu message tương tự WSDL Enumeration."
    )

    add_code_block(
        doc,
        "Ví dụ 2.2. So sánh hợp đồng định nghĩa dịch vụ giữa GraphQL SDL và gRPC Protobuf",
        """# (A) GraphQL Schema & Query (Chọn đúng trường cần thiết, tránh Over-fetching)
type Transaction { id: ID!, amount: Int!, status: String!, createdAt: String! }
type Query { myTransactions(limit: Int = 10): [Transaction!]! }

# (B) gRPC Protocol Buffers (.proto - Tuần tự hóa nhị phân trên HTTP/2)
syntax = "proto3";
package payhub.settlement.v1;
service SettlementService {
  rpc VerifyTransaction (VerifyRequest) returns (VerifyResponse);
}
message VerifyRequest { string transaction_ref = 1; int64 expected_amount = 2; }
message VerifyResponse { string status = 1; int64 ledger_amount = 2; }"""
    )

    add_figure(
        doc,
        DIAG_DIR / "fig2_2_api_gateway_microservices.png",
        "Hình 2.2. Sơ đồ kiến trúc API Gateway điều phối đa giao thức (REST, GraphQL, gRPC, SOAP)",
        width_cm=15.4,
    )

    add_h2(doc, "2.5. So sánh đa chiều 4 mô hình Web Service / API")
    add_body(
        doc,
        "Việc lựa chọn kiến trúc Web Service phù hợp phụ thuộc vào sự cân bằng giữa hiệu năng, tính chặt chẽ của hợp đồng dữ liệu, khả năng mở rộng và yêu cầu bảo mật. Bảng 2.1 tổng hợp so sánh đa chiều bốn mô hình chủ đạo trong hệ sinh thái dịch vụ web hiện đại."
    )

    add_table(
        doc,
        ["Tiêu chí đánh giá", "SOAP Web Service", "RESTful API", "GraphQL", "gRPC"],
        [
            ["Bản chất", "Giao thức chuẩn hóa chặt (W3C)", "Phong cách kiến trúc trên HTTP", "Ngôn ngữ truy vấn & Schema Runtime", "Framework RPC hiệu năng cao"],
            ["Giao thức vận chuyển", "HTTP/HTTPS, SMTP, JMS, TCP", "HTTP/1.1, HTTP/2, HTTPS", "HTTP/HTTPS, WebSocket", "Bắt buộc HTTP/2 (kèm TLS/mTLS)"],
            ["Định dạng dữ liệu", "XML (văn bản, thẻ đóng/mở dày)", "JSON (chủ yếu), XML, Plain Text", "JSON (theo cấu trúc Query)", "Protocol Buffers (Nhị phân)"],
            ["Định nghĩa hợp đồng", "WSDL + XML Schema (XSD)", "OpenAPI (Swagger) / JSON Schema", "GraphQL SDL (.graphql)", "Tệp .proto (Protobuf Schema)"],
            ["Hiệu năng & Băng thông", "Thấp hơn (XML nặng, parse chậm)", "Cao, nhẹ hơn nhiều so với SOAP", "Tối ưu băng thông phía Client", "Rất cao (nhị phân + HTTP/2)"],
            ["Hỗ trợ Streaming", "Không tự nhiên (Request/Response)", "Hạn chế (SSE / Polling)", "Subscriptions qua WebSocket", "Hỗ trợ mạnh 4 kiểu Streaming"],
            ["Cơ chế Caching", "Phức tạp (thường dùng POST)", "Tích hợp sẵn HTTP Caching", "Khó hơn (cần normalized cache)", "Không dùng HTTP Cache mặc định"],
            ["Chuẩn bảo mật gốc", "WS-Security (XML Sig/Enc), SAML", "TLS/HTTPS, OAuth 2.0, JWT", "TLS + OAuth 2.0/JWT + Depth Limit", "TLS/mTLS + Token Metadata"],
            ["Bề mặt tấn công đặc thù", "XXE, XML Bomb, WSDL Enum, XPath Inj", "BOLA, Mass Assign, JWT, SQLi, Flood", "Query Depth DoS, Batching, Introspection", "Protobuf Tampering, Reflection Enum, WAF mù nhị phân"],
            ["Ngữ cảnh sử dụng tối ưu", "Ngân hàng lõi, Bảo hiểm, Chính phủ điện tử", "Web/Mobile public API, Microservices", "BFF cho Mobile/SPA đa dữ liệu lồng nhau", "Giao tiếp nội bộ Microservices tốc độ cao"],
        ],
        col_widths_cm=[3.0, 3.2, 3.2, 3.2, 3.2],
        caption="Bảng 2.1. Bảng so sánh đa chiều 4 mô hình Web Service / API (SOAP, RESTful, GraphQL, gRPC)",
    )
