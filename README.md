# PayHub Web Service Security Lab (Red Team – Blue Team – SIEM)

Hệ thống thực nghiệm **An toàn, bảo mật, phòng thủ nhiều lớp và giám sát tấn công hiện đại cho Web Service** mô phỏng nền tảng Ví điện tử & Thương mại **PayHub** (hỗ trợ cả **RESTful API** và **SOAP/XML Partner Gateway**).

## 1. Cấu trúc Repository

```text
webservice-security-lab/
├── docker-compose.yml              # Điều phối hạ tầng Docker (dmz_net, internal_net, monitor_net)
├── .env.example                    # Biến môi trường cấu hình SECURITY_MODE & WAF_MODE
├── start_local_lab.ps1             # Khởi chạy Lab nhẹ không cần Docker (Windows)
├── stop_local_lab.ps1              # Dừng toàn bộ tiến trình Lab
├── edge-gateway/                   # API Gateway HTTPS (TLS 1.2/1.3), Rate Limit, ModSecurity CRS
├── services/
│   ├── soap-service/               # SOAP/XML Partner Gateway (Python Flask + lxml + WSDL/XSD)
│   └── rest-service/               # RESTful Core API (Node.js + Express + SQLite + Swagger UI)
├── siem-monitoring/                # SIEM Server (Splunk SPL / ELK configs + SOC Dashboard)
├── exploits/                       # 6 kịch bản khai thác Red Team & Bộ kiểm thử tự động
└── docs/                           # Sơ đồ kiến trúc, bằng chứng thực nghiệm & Báo cáo tiểu luận
```

## 2. Hai chế độ triển khai (Dual-Runtime)

### Cách A: Chạy nhanh bằng Local Lightweight Runtime (Không cần Docker, < 50 MB)
Yêu cầu: Node.js (>= 22) và Python (>= 3.10).
```powershell
# Khởi chạy ở chế độ Vulnerable (Chưa vá, WAF DetectionOnly)
.\start_local_lab.ps1 -Mode vulnerable

# Chạy toàn bộ 6 kịch bản kiểm thử Red vs. Blue + sinh bằng chứng JSON
python exploits\run_all_scenarios.py

# Khởi chạy ở chế độ Patched (Vá mã nguồn + WAF On + Rate Limiting)
.\start_local_lab.ps1 -Mode patched

# Dừng hệ thống
.\stop_local_lab.ps1
```

### Cách B: Triển khai đầy đủ bằng Docker Compose
```bash
cp .env.example .env
# Chế độ Vulnerable: SECURITY_MODE=vulnerable, WAF_MODE=DetectionOnly
docker compose up -d --build

# Chuyển sang chế độ Patched + WAF On + Rate Limit
SECURITY_MODE=patched WAF_MODE=On docker compose up -d
```

## 3. Địa chỉ truy cập Lab
- **HTTPS Edge Gateway (Điểm vào duy nhất)**: `https://127.0.0.1:8443`
- **OpenAPI / Swagger UI**: `https://127.0.0.1:8443/api-docs`
- **SOAP WSDL**: `https://127.0.0.1:8443/soap/wsdl`
- **SIEM SOC Dashboard**: `http://127.0.0.1:8000` (hoặc `https://127.0.0.1:8443/soc/`)

## 4. Danh mục 6 kịch bản thực nghiệm (OWASP API Top 10 2023)
1. **XXE (`01_xxe_attack.py`)**: Đọc tệp sandbox nội bộ trên SOAP/XML service; chặn bằng ModSecurity Rule `999100`/`999101`, tắt DTD & XSD Schema.
2. **XML Bomb (`02_xml_bomb.py`)**: Tấn công Billion Laughs gây tăng tải bộ nhớ/độ trễ; chặn bằng Body Size Limit (`64KB`), tắt DTD & `huge_tree=False`.
3. **JWT Forgery (`03_jwt_forgery.py`)**: Giả mạo `alg:none` & bẻ khóa secret yếu `secret123` (OWASP API2); vá bằng whitelist `algorithms: ["HS256"]`, secret 256-bit & thu hồi token.
4. **BOLA + Mass Assignment (`04_bola_mass_assignment.py`)**: Quét ID giao dịch `1001..1012` (API1) và nâng quyền `role: admin` (API3); vá bằng kiểm tra quyền sở hữu RBAC & Joi DTO Whitelist.
5. **SQL Injection (`05_sqli_api.py`)**: Đăng nhập vượt xác thực qua `admin' -- `; vá bằng ModSecurity CRS `942100` & Parameterized Query.
6. **API Brute-force (`06_bruteforce_flood.py`)**: Dò mật khẩu tốc độ cao (API4); vá bằng Nginx Rate Limit (`429`) & Account Lockout (`423`).
