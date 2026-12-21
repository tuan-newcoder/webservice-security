# PayHub Web Service Security Lab (Red Team – Blue Team – SIEM)

Hệ thống thực nghiệm **An toàn, bảo mật, phòng thủ nhiều lớp và giám sát tấn công hiện đại cho Web Service** mô phỏng nền tảng Ví điện tử & Thương mại **PayHub** (hỗ trợ cả **RESTful API** và **SOAP/XML Partner Gateway**).

## 1. Cấu trúc Repository

```text
webservice-security-lab/
├── docker-compose.yml              # Điều phối hạ tầng Docker (dmz_net, internal_net, monitor_net)
├── .env.example                    # Biến môi trường cấu hình SECURITY_MODE, WAF_MODE, RATE_LIMIT
├── start_local_lab.ps1 / .sh       # Khởi chạy Lab nhẹ không cần Docker (Windows / Linux & macOS)
├── stop_local_lab.ps1 / .sh        # Dừng toàn bộ tiến trình Lab
├── edge-gateway/                   # API Gateway HTTPS (TLS 1.2/1.3), Anti-XFF Rate Limit, ModSecurity CRS
├── services/
│   ├── soap-service/               # SOAP/XML Partner Gateway (Python Flask + lxml + WSDL/XSD)
│   └── rest-service/               # RESTful Core API (Node.js + Express + SQLite WAL + Swagger UI)
├── siem-monitoring/                # SIEM Server (Splunk SPL / ELK configs + SOC Dashboard chống XSS/CSP)
├── exploits/                       # 6 kịch bản Red Team, run_all_scenarios.py & verify_hardening.py
└── docs/                           # Sơ đồ kiến trúc, bằng chứng thực nghiệm & Báo cáo tiểu luận
```

## 2. Hai chế độ triển khai (Dual-Runtime)

### Cách A: Chạy nhanh bằng Local Lightweight Runtime (Không cần Docker, < 50 MB)
Yêu cầu: Node.js (>= 22) và Python (>= 3.10).

**Windows (PowerShell):**
```powershell
# Khởi chạy ở chế độ Vulnerable (Chưa vá, WAF DetectionOnly)
.\start_local_lab.ps1 -Mode vulnerable

# Chạy toàn bộ 6 kịch bản kiểm thử Red vs. Blue + sinh bằng chứng JSON
python exploits\run_all_scenarios.py

# Chạy bộ kiểm thử các lớp phòng thủ nâng cao (Hardening Suite)
python exploits\verify_hardening.py

# Khởi chạy ở chế độ Patched (Vá mã nguồn + WAF On + Rate Limiting)
.\start_local_lab.ps1 -Mode patched

# Dừng hệ thống
.\stop_local_lab.ps1
```

**Linux / macOS (Bash):**
```bash
# Khởi chạy chế độ Vulnerable hoặc Patched
./start_local_lab.sh --mode vulnerable
./start_local_lab.sh --mode patched

# Chạy bộ kiểm thử
python3 exploits/run_all_scenarios.py
python3 exploits/verify_hardening.py

# Dừng hệ thống
./stop_local_lab.sh
```

### Cách B: Triển khai đầy đủ bằng Docker Compose
```bash
cp .env.example .env
# Chế độ Vulnerable: SECURITY_MODE=vulnerable, WAF_MODE=DetectionOnly, RATE_LIMIT_DRY_RUN=on
docker compose up -d --build

# Chuyển sang chế độ Patched + WAF On + Rate Limit thực thi
SECURITY_MODE=patched WAF_MODE=On RATE_LIMIT_DRY_RUN=off docker compose up -d
```

## 3. Địa chỉ truy cập Lab & Quy trình Demo trong suốt
- **PayHub Ví điện tử Web App (SPA trong suốt)**: `https://127.0.0.1:8443` (`/login`, `/wallet`, `/transfer`, `/transactions/:id`, `/invoices`, `/profile`, `/admin`)
- **OpenAPI / Swagger UI**: `https://127.0.0.1:8443/api-docs`
- **SOAP WSDL**: `https://127.0.0.1:8443/soap/wsdl` (ở chế độ `patched` yêu cầu header `X-Partner-Key`)
- **SIEM SOC Dashboard (tách biệt với Web người dùng)**: `http://127.0.0.1:8000` (hoặc `https://127.0.0.1:8443/soc/`)

> Tài khoản người dùng mẫu khi demo trên giao diện thật: `alice / Alice@123`, `bob / Bob@456`, `charlie / 123456`, `admin / Admin@PayHub2026`. Hóa đơn đối tác SOAP mẫu: `BANK_VN_01` / `INV-2026-001`.

## 4. Danh mục 6 kịch bản thực nghiệm & Phòng thủ Nâng cao (OWASP API Top 10 2023)
1. **XXE (`01_xxe_attack.py`)**: Đọc tệp sandbox nội bộ trên SOAP/XML service; chặn bằng ModSecurity Rule `999100`/`999101`, tắt DTD & XSD Schema, đồng thời xác thực `X-Partner-Key` và quyền sở hữu `partnerCode`.
2. **XML Bomb (`02_xml_bomb.py`)**: Tấn công Billion Laughs gây tăng tải bộ nhớ/độ trễ; chặn bằng Body Size Limit (`64KB` tại cả Edge & App), tắt DTD & `huge_tree=False`.
3. **JWT Forgery (`03_jwt_forgery.py`)**: Giả mạo `alg:none` & bẻ khóa secret yếu `secret123` (OWASP API2); vá bằng whitelist `algorithms: ["HS256"]`, secret 256-bit, thu hồi token `jti` có TTL và kiểm tra timing an toàn khi đăng nhập.
4. **BOLA + Mass Assignment (`04_bola_mass_assignment.py`)**: Quét ID giao dịch `1001..1012` (API1) và nâng quyền `role: admin` (API3); vá bằng kiểm tra quyền sở hữu RBAC, Joi DTO Whitelist và giao dịch SQLite `BEGIN IMMEDIATE` chống double-spend.
5. **SQL Injection (`05_sqli_api.py`)**: Đăng nhập vượt xác thực không cần biết trước username qua `' OR 1=1 -- `; vá bằng ModSecurity CRS `942100` (chuẩn hóa URL-encoding & bắt cả biến thể không dùng `--`) & Parameterized Query.
6. **API Brute-force (`06_bruteforce_flood.py`)**: Dò mật khẩu tốc độ cao (API4); vá bằng Rate Limit chống giả mạo `X-Forwarded-For` (`429`) & Account Lockout (`423`), kèm SIEM SOC Dashboard chống Stored XSS bằng HTML escaping & CSP nghiêm ngặt.
