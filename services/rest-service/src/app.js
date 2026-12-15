const fs = require("node:fs");
const path = require("node:path");
const express = require("express");
const jwt = require("jsonwebtoken");
const Joi = require("joi");
const bcrypt = require("bcryptjs");
const swaggerUi = require("swagger-ui-express");
const { v4: uuidv4 } = require("uuid");
const { initDatabase } = require("./db");
const openApiDoc = require("./openapi.json");

const PORT = parseInt(process.env.PORT || "3000", 10);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";
const SECURITY_MODE = (process.env.SECURITY_MODE || "vulnerable").toLowerCase();

const JWT_WEAK_SECRET = process.env.JWT_WEAK_SECRET || "secret123";
const JWT_STRONG_SECRET =
  process.env.JWT_STRONG_SECRET ||
  "PayHub_2026_SuperStrong_256Bit_HMAC_Secret_Key_DoNotHardcode_9xK7mP2qR8vL!";
const JWT_ISSUER = process.env.JWT_ISSUER || "payhub-auth-service";

if (SECURITY_MODE === "patched" && JWT_STRONG_SECRET.length < 32) {
  console.warn(
    "[rest-api-service] WARNING: JWT_STRONG_SECRET is shorter than 32 characters; use >= 256-bit secret in patched mode."
  );
}

// Precomputed dummy bcrypt hash to equalize timing when username does not exist
const DUMMY_BCRYPT_HASH = bcrypt.hashSync("payhub-dummy-timing-guard", 10);

const APP_LOG_PATH =
  process.env.APP_LOG_PATH ||
  path.join(__dirname, "..", "..", "..", "logs", "app_security.jsonl");

fs.mkdirSync(path.dirname(APP_LOG_PATH), { recursive: true });
let logFd = fs.openSync(APP_LOG_PATH, "a");

const db = initDatabase();

// Cached prepared statements for hot query paths
const stmts = {
  findUserByUsername: db.prepare(
    "SELECT id, public_id, username, password_hash, full_name, email, phone, role, balance, failed_attempts, locked_until FROM users WHERE username = ?"
  ),
  findUserByIdPublic: db.prepare(
    "SELECT public_id, username, full_name, email, phone, role, balance, created_at FROM users WHERE id = ?"
  ),
  findUserByIdFull: db.prepare(
    "SELECT id, public_id, username, full_name, email, phone, role, balance, created_at FROM users WHERE id = ?"
  ),
  findUserRoleById: db.prepare("SELECT role FROM users WHERE id = ?"),
  findRevokedToken: db.prepare("SELECT jti FROM revoked_tokens WHERE jti = ?"),
  insertRevokedToken: db.prepare(
    "INSERT OR IGNORE INTO revoked_tokens (jti, revoked_at, expires_at) VALUES (?, ?, ?)"
  ),
  purgeExpiredRevoked: db.prepare(
    "DELETE FROM revoked_tokens WHERE expires_at > 0 AND expires_at < ?"
  ),
  updateLoginFails: db.prepare(
    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?"
  ),
  resetLoginFails: db.prepare(
    "UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?"
  ),
  findAllTxs: db.prepare("SELECT * FROM transactions ORDER BY id ASC"),
  findUserTxs: db.prepare(
    "SELECT * FROM transactions WHERE owner_id = ? ORDER BY id ASC"
  ),
  findTxById: db.prepare("SELECT * FROM transactions WHERE id = ?"),
  findTxByPublicId: db.prepare("SELECT * FROM transactions WHERE public_id = ?"),
  findSenderById: db.prepare(
    "SELECT id, username, balance FROM users WHERE id = ?"
  ),
  findRecipientByUsername: db.prepare(
    "SELECT id, username FROM users WHERE username = ?"
  ),
  debitUserAtomic: db.prepare(
    "UPDATE users SET balance = balance - ? WHERE id = ? AND balance >= ?"
  ),
  creditUser: db.prepare("UPDATE users SET balance = balance + ? WHERE id = ?"),
  maxTxId: db.prepare(
    "SELECT COALESCE(MAX(id), 1000) AS max_id FROM transactions"
  ),
  insertTx: db.prepare(
    "INSERT INTO transactions (id, public_id, owner_id, sender_account, receiver_account, amount, currency, status, secret_memo, created_at) VALUES (?, ?, ?, ?, ?, ?, 'VND', 'COMPLETED', ?, ?)"
  ),
  findAuditUsers: db.prepare(
    "SELECT id, public_id, username, full_name, email, role, balance FROM users ORDER BY id ASC"
  ),
};

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "512kb" }));

function getClientIp(req) {
  const fwd = req.headers["x-forwarded-for"];
  if (typeof fwd === "string" && fwd.trim()) {
    return fwd.split(",")[0].trim();
  }
  return req.socket?.remoteAddress || "127.0.0.1";
}

function writeSecurityLog({
  req,
  status,
  event_type,
  level = "INFO",
  user_id = "anonymous",
  detail = {},
}) {
  const record = {
    timestamp: new Date().toISOString(),
    service: "rest-api-service",
    tx_id: req.headers["x-gateway-tx-id"] || null,
    level,
    src_ip: getClientIp(req),
    user_id: String(user_id),
    method: req.method,
    uri_path: req.originalUrl.split("?")[0],
    status,
    event_type,
    security_mode: SECURITY_MODE,
    detail,
  };
  const line = JSON.stringify(record) + "\n";
  try {
    fs.writeSync(logFd, line, null, "utf8");
  } catch {
    fs.mkdirSync(path.dirname(APP_LOG_PATH), { recursive: true });
    logFd = fs.openSync(APP_LOG_PATH, "a");
    fs.writeSync(logFd, line, null, "utf8");
  }
}

function decodeJwtPart(b64u) {
  const normalized = b64u.replace(/-/g, "+").replace(/_/g, "/");
  const pad =
    normalized.length % 4 === 0 ? "" : "=".repeat(4 - (normalized.length % 4));
  return JSON.parse(Buffer.from(normalized + pad, "base64").toString("utf8"));
}

function authenticateJwt(req, res, next) {
  const authHeader = req.headers.authorization || "";
  if (!authHeader.startsWith("Bearer ")) {
    writeSecurityLog({
      req,
      status: 401,
      event_type: "AUTH_MISSING_TOKEN",
      level: "WARN",
      detail: { reason: "Missing Bearer token" },
    });
    return res.status(401).json({ error: "Authorization Bearer token required" });
  }

  const token = authHeader.slice(7).trim();
  const parts = token.split(".");
  if (parts.length !== 3) {
    writeSecurityLog({
      req,
      status: 401,
      event_type: "JWT_MALFORMED",
      level: "WARN",
      detail: { reason: "Invalid JWT segment count" },
    });
    return res.status(401).json({ error: "Malformed JWT token" });
  }

  let header;
  try {
    header = decodeJwtPart(parts[0]);
  } catch {
    writeSecurityLog({
      req,
      status: 401,
      event_type: "JWT_INVALID_HEADER",
      level: "WARN",
    });
    return res.status(401).json({ error: "Invalid JWT header" });
  }

  if (SECURITY_MODE === "vulnerable") {
    // VULNERABILITY 1 (API2): Accepts alg: none unsigned JWT tokens!
    if (String(header.alg || "").toLowerCase() === "none") {
      try {
        const payload = decodeJwtPart(parts[1]);
        req.user = payload;
        writeSecurityLog({
          req,
          status: 200,
          event_type: "JWT_ALG_NONE_ACCEPTED",
          level: "CRITICAL",
          user_id: payload.username || payload.id || "forged",
          detail: { claimed_role: payload.role, alg: header.alg },
        });
        return next();
      } catch {
        return res.status(401).json({ error: "Invalid JWT payload" });
      }
    }

    // VULNERABILITY 2 (API2): Uses weak HMAC secret ('secret123')
    try {
      const payload = jwt.verify(token, JWT_WEAK_SECRET, {
        algorithms: ["HS256"],
      });
      req.user = payload;
      return next();
    } catch (err) {
      writeSecurityLog({
        req,
        status: 401,
        event_type: "JWT_INVALID_SIGNATURE",
        level: "WARN",
        detail: { reason: err.message },
      });
      return res.status(401).json({ error: "Invalid or expired token" });
    }
  }

  // PATCHED MODE: Strict algorithm whitelist (HS256 only), strong secret, issuer & revocation check
  if (header.alg !== "HS256") {
    writeSecurityLog({
      req,
      status: 401,
      event_type: "JWT_ALG_MISMATCH",
      level: "HIGH",
      detail: { rejected_alg: header.alg, allowed: ["HS256"] },
    });
    return res
      .status(401)
      .json({ error: "Unsupported JWT signing algorithm" });
  }

  try {
    const payload = jwt.verify(token, JWT_STRONG_SECRET, {
      algorithms: ["HS256"],
      issuer: JWT_ISSUER,
    });
    if (payload.jti) {
      const revoked = stmts.findRevokedToken.get(payload.jti);
      if (revoked) {
        writeSecurityLog({
          req,
          status: 401,
          event_type: "JWT_TOKEN_REVOKED",
          level: "WARN",
          user_id: payload.username,
          detail: { jti: payload.jti },
        });
        return res.status(401).json({ error: "Token has been revoked" });
      }
    }
    req.user = payload;
    return next();
  } catch (err) {
    writeSecurityLog({
      req,
      status: 401,
      event_type: "JWT_INVALID_SIGNATURE",
      level: "HIGH",
      detail: { reason: err.message },
    });
    return res.status(401).json({ error: "Invalid or expired JWT token" });
  }
}

// Swagger UI & Portal
app.use("/api-docs", swaggerUi.serve, swaggerUi.setup(openApiDoc));

app.get("/", (_req, res) => {
  res.type("html").send(`<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <title>PayHub Core RESTful API</title>
  <style>
    body { font-family: 'Segoe UI', Arial, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 40px; }
    .card { max-width: 820px; margin: 0 auto; background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 28px; }
    h1 { margin-top: 0; color: #38bdf8; }
    .badge { display: inline-block; padding: 4px 12px; border-radius: 999px; font-weight: 700; font-size: 13px; }
    .vuln { background: #991b1b; color: #fecaca; }
    .patched { background: #065f46; color: #a7f3d0; }
    code { background: #0f172a; padding: 2px 6px; border-radius: 4px; color: #93c5fd; }
    a { color: #38bdf8; }
    table { width: 100%; border-collapse: collapse; margin-top: 16px; }
    th, td { text-align: left; padding: 10px; border-bottom: 1px solid #334155; font-size: 14px; }
    th { color: #94a3b8; }
  </style>
</head>
<body>
  <div class="card">
    <h1>PayHub E-Wallet & Commerce Core API</h1>
    <p>Trạng thái hệ thống:
      <span class="badge ${SECURITY_MODE === "patched" ? "patched" : "vuln"}">
        SECURITY_MODE=${SECURITY_MODE.toUpperCase()}
      </span>
    </p>
    <p>Tài liệu OpenAPI 3.0 tương tác: <a href="/api-docs">/api-docs (Swagger UI)</a></p>
    <table>
      <tr><th>Endpoint</th><th>Method</th><th>Chức năng</th><th>Kịch bản Lab</th></tr>
      <tr><td><code>/api/auth/login</code></td><td>POST</td><td>Đăng nhập cấp JWT</td><td>SQLi, Weak Secret, Brute-force</td></tr>
      <tr><td><code>/api/transactions/:id</code></td><td>GET</td><td>Chi tiết giao dịch</td><td>BOLA / IDOR (OWASP API1)</td></tr>
      <tr><td><code>/api/users/profile</code></td><td>PUT</td><td>Cập nhật hồ sơ</td><td>Mass Assignment (OWASP API3)</td></tr>
      <tr><td><code>/api/admin/audit</code></td><td>GET</td><td>Nhật ký quản trị</td><td>JWT alg:none / Forgery (API2)</td></tr>
    </table>
  </div>
</body>
</html>`);
});

app.get("/api/health", (_req, res) => {
  res.json({
    status: "ok",
    service: "rest-api-service",
    security_mode: SECURITY_MODE,
    timestamp: new Date().toISOString(),
  });
});

// 1. Auth Login (SQLi + Brute-force + Weak JWT Secret in Vulnerable Mode)
const loginSchema = Joi.object({
  username: Joi.string().min(1).max(128).required(),
  password: Joi.string().min(1).max(128).required(),
});

app.post("/api/auth/login", (req, res) => {
  const { error, value } = loginSchema.validate(req.body || {});
  if (error) {
    return res.status(400).json({ error: error.details[0].message });
  }
  const { username, password } = value;

  if (SECURITY_MODE === "vulnerable") {
    // VULNERABILITY (API8): String concatenation SQL Injection!
    const rawSql = `SELECT id, public_id, username, full_name, email, phone, role, balance FROM users WHERE username = '${username}' AND password_plain = '${password}'`;
    try {
      const user = db.prepare(rawSql).get();
      if (!user) {
        writeSecurityLog({
          req,
          status: 401,
          event_type: "LOGIN_FAILED",
          level: "WARN",
          user_id: username,
          detail: { username },
        });
        return res.status(401).json({ error: "Invalid username or password" });
      }

      const isSqli = /['";\-]{1,}|(\bOR\b|\bUNION\b)/i.test(username);
      const token = jwt.sign(
        {
          id: user.id,
          public_id: user.public_id,
          username: user.username,
          role: user.role,
        },
        JWT_WEAK_SECRET,
        { algorithm: "HS256", expiresIn: "2h", issuer: JWT_ISSUER }
      );

      writeSecurityLog({
        req,
        status: 200,
        event_type: isSqli ? "SQLI_AUTH_BYPASS_SUCCEEDED" : "LOGIN_SUCCESS",
        level: isSqli ? "CRITICAL" : "INFO",
        user_id: user.username,
        detail: {
          role: user.role,
          executed_sql: rawSql,
        },
      });

      return res.json({
        message: "Login successful",
        token,
        user: {
          id: user.id,
          public_id: user.public_id,
          username: user.username,
          full_name: user.full_name,
          role: user.role,
          balance: user.balance,
        },
      });
    } catch (sqlErr) {
      writeSecurityLog({
        req,
        status: 500,
        event_type: "SQL_SYNTAX_ERROR",
        level: "WARN",
        user_id: username,
        detail: { error: sqlErr.message, sql: rawSql },
      });
      return res.status(500).json({ error: "SQL error", detail: sqlErr.message });
    }
  }

  // PATCHED MODE: Parameterized Query + constant-time bcrypt + Account Lockout
  const looksLikeSqli = /['";]|--|\b(OR|UNION|SELECT|DROP)\b/i.test(username);
  if (looksLikeSqli) {
    writeSecurityLog({
      req,
      status: 401,
      event_type: "SQLI_NEUTRALIZED_BY_PARAM_QUERY",
      level: "HIGH",
      user_id: username.slice(0, 48),
      detail: { reason: "Parameterized query prevented SQL injection payload" },
    });
  }

  const user = stmts.findUserByUsername.get(username);

  if (!user) {
    // Equalize bcrypt work to prevent timing-based username enumeration
    bcrypt.compareSync(password, DUMMY_BCRYPT_HASH);
    writeSecurityLog({
      req,
      status: 401,
      event_type: "LOGIN_FAILED",
      level: "WARN",
      user_id: username.slice(0, 48),
      detail: { reason: "Unknown username" },
    });
    return res.status(401).json({ error: "Invalid username or password" });
  }

  const nowMs = Date.now();
  if (user.locked_until && user.locked_until > nowMs) {
    writeSecurityLog({
      req,
      status: 423,
      event_type: "ACCOUNT_LOCKED_BLOCKED",
      level: "HIGH",
      user_id: user.username,
      detail: {
        locked_remaining_sec: Math.ceil((user.locked_until - nowMs) / 1000),
      },
    });
    return res.status(423).json({
      error: "Account temporarily locked due to multiple failed login attempts",
    });
  }

  const validPwd = bcrypt.compareSync(password, user.password_hash);
  if (!validPwd) {
    const newFails = user.failed_attempts + 1;
    const lockUntil = newFails >= 5 ? nowMs + 5 * 60 * 1000 : 0;
    stmts.updateLoginFails.run(newFails, lockUntil, user.id);
    writeSecurityLog({
      req,
      status: lockUntil ? 423 : 401,
      event_type: lockUntil ? "ACCOUNT_LOCKOUT_TRIGGERED" : "LOGIN_FAILED",
      level: lockUntil ? "HIGH" : "WARN",
      user_id: user.username,
      detail: { failed_attempts: newFails },
    });
    if (lockUntil) {
      return res.status(423).json({
        error: "Account locked after 5 consecutive failed attempts",
      });
    }
    return res.status(401).json({ error: "Invalid username or password" });
  }

  stmts.resetLoginFails.run(user.id);

  const token = jwt.sign(
    {
      id: user.id,
      public_id: user.public_id,
      username: user.username,
      role: user.role,
      jti: uuidv4(),
    },
    JWT_STRONG_SECRET,
    { algorithm: "HS256", expiresIn: "15m", issuer: JWT_ISSUER }
  );

  writeSecurityLog({
    req,
    status: 200,
    event_type: "LOGIN_SUCCESS",
    level: "INFO",
    user_id: user.username,
    detail: { role: user.role },
  });

  return res.json({
    message: "Login successful",
    token,
    user: {
      public_id: user.public_id,
      username: user.username,
      full_name: user.full_name,
      role: user.role,
      balance: user.balance,
    },
  });
});

app.post("/api/auth/logout", authenticateJwt, (req, res) => {
  const nowMs = Date.now();
  if (req.user?.jti) {
    const expMs = req.user.exp ? req.user.exp * 1000 : nowMs + 15 * 60 * 1000;
    stmts.insertRevokedToken.run(req.user.jti, new Date(nowMs).toISOString(), expMs);
  }
  stmts.purgeExpiredRevoked.run(nowMs);
  writeSecurityLog({
    req,
    status: 200,
    event_type: "LOGOUT_TOKEN_REVOKED",
    user_id: req.user.username,
  });
  return res.json({ message: "Logged out and token revoked" });
});

// 2. Profile View & Update (Mass Assignment - OWASP API3)
const patchedProfileSchema = Joi.object({
  full_name: Joi.string().min(2).max(80).optional(),
  email: Joi.string().email().max(120).optional(),
  phone: Joi.string()
    .pattern(/^[0-9]{9,15}$/)
    .optional(),
}).options({ abortEarly: false, allowUnknown: false });

app.get("/api/users/profile", authenticateJwt, (req, res) => {
  const user =
    SECURITY_MODE === "patched"
      ? stmts.findUserByIdPublic.get(req.user.id)
      : stmts.findUserByIdFull.get(req.user.id);
  if (!user) {
    return res.status(404).json({ error: "User not found" });
  }
  return res.json({ profile: user });
});

app.put("/api/users/profile", authenticateJwt, (req, res) => {
  const body = req.body || {};

  if (SECURITY_MODE === "vulnerable") {
    // VULNERABILITY (API3 - Mass Assignment / BOPLA): Directly binds request body fields into SQL UPDATE!
    const allowedColumns = ["full_name", "email", "phone", "role", "balance"];
    const updates = [];
    const params = [];
    const elevatedFields = [];

    for (const key of Object.keys(body)) {
      if (allowedColumns.includes(key)) {
        updates.push(`${key} = ?`);
        params.push(body[key]);
        if (key === "role" || key === "balance") {
          elevatedFields.push(key);
        }
      }
    }

    if (updates.length === 0) {
      return res.status(400).json({ error: "No fields provided" });
    }
    params.push(req.user.id);
    db.prepare(`UPDATE users SET ${updates.join(", ")} WHERE id = ?`).run(
      ...params
    );

    const updated = db
      .prepare(
        "SELECT id, public_id, username, full_name, email, phone, role, balance FROM users WHERE id = ?"
      )
      .get(req.user.id);

    writeSecurityLog({
      req,
      status: 200,
      event_type:
        elevatedFields.length > 0
          ? "MASS_ASSIGNMENT_EXPLOIT_SUCCEEDED"
          : "PROFILE_UPDATED",
      level: elevatedFields.length > 0 ? "CRITICAL" : "INFO",
      user_id: req.user.username,
      detail: {
        modified_fields: Object.keys(body),
        sensitive_fields: elevatedFields,
      },
    });

    return res.json({ message: "Profile updated", profile: updated });
  }

  // PATCHED MODE: Strict DTO Whitelist via Joi (forbids role, balance, id, etc.)
  const forbiddenKeys = Object.keys(body).filter(
    (k) => !["full_name", "email", "phone"].includes(k)
  );
  const { error, value } = patchedProfileSchema.validate(body);
  if (error || forbiddenKeys.length > 0) {
    writeSecurityLog({
      req,
      status: 400,
      event_type:
        forbiddenKeys.length > 0
          ? "MASS_ASSIGNMENT_ATTEMPT"
          : "DTO_VALIDATION_FAILED",
      level: forbiddenKeys.length > 0 ? "HIGH" : "WARN",
      user_id: req.user.username,
      detail: {
        forbidden_fields: forbiddenKeys,
        validation_errors: error ? error.details.map((d) => d.message) : [],
      },
    });
    return res.status(400).json({
      error: "Validation failed: forbidden or invalid profile fields",
      forbidden_fields: forbiddenKeys,
    });
  }

  const fields = [];
  const params = [];
  for (const [k, v] of Object.entries(value)) {
    fields.push(`${k} = ?`);
    params.push(v);
  }
  if (fields.length === 0) {
    return res.status(400).json({
      error: "Provide at least one allowed field (full_name, email, phone)",
    });
  }
  params.push(req.user.id);
  db.prepare(`UPDATE users SET ${fields.join(", ")} WHERE id = ?`).run(
    ...params
  );

  const updated = db
    .prepare(
      "SELECT public_id, username, full_name, email, phone, role, balance FROM users WHERE id = ?"
    )
    .get(req.user.id);

  writeSecurityLog({
    req,
    status: 200,
    event_type: "PROFILE_UPDATED",
    user_id: req.user.username,
    detail: { modified_fields: Object.keys(value) },
  });

  return res.json({ message: "Profile updated safely", profile: updated });
});

// 3. Transactions & BOLA/IDOR (OWASP API1)
app.get("/api/transactions", authenticateJwt, (req, res) => {
  const rows =
    req.user.role === "admin"
      ? stmts.findAllTxs.all()
      : stmts.findUserTxs.all(req.user.id);
  return res.json({ count: rows.length, transactions: rows });
});

app.get("/api/transactions/:id", authenticateJwt, (req, res) => {
  const param = req.params.id;
  const isNumeric = /^[0-9]+$/.test(param);
  const tx = isNumeric
    ? stmts.findTxById.get(Number(param))
    : stmts.findTxByPublicId.get(param);

  if (!tx) {
    writeSecurityLog({
      req,
      status: 404,
      event_type: "TX_NOT_FOUND",
      level: "WARN",
      user_id: req.user.username,
      detail: { requested_id: param },
    });
    return res.status(404).json({ error: "Transaction not found" });
  }

  if (SECURITY_MODE === "vulnerable") {
    // VULNERABILITY (API1 - BOLA/IDOR): Missing ownership verification!
    const unauthorized = tx.owner_id !== req.user.id && req.user.role !== "admin";
    writeSecurityLog({
      req,
      status: 200,
      event_type: unauthorized ? "BOLA_DATA_EXPOSURE" : "TX_VIEWED",
      level: unauthorized ? "CRITICAL" : "INFO",
      user_id: req.user.username,
      detail: {
        requested_id: param,
        actual_owner_id: tx.owner_id,
        requester_id: req.user.id,
      },
    });
    return res.json({ transaction: tx });
  }

  // PATCHED MODE: Strict RBAC & ownership check
  if (tx.owner_id !== req.user.id && req.user.role !== "admin") {
    writeSecurityLog({
      req,
      status: 403,
      event_type: "BOLA_ACCESS_DENIED",
      level: "HIGH",
      user_id: req.user.username,
      detail: {
        requested_id: param,
        actual_owner_id: tx.owner_id,
        requester_id: req.user.id,
      },
    });
    return res.status(403).json({
      error: "Forbidden: You do not have permission to access this transaction",
    });
  }

  writeSecurityLog({
    req,
    status: 200,
    event_type: "TX_VIEWED",
    user_id: req.user.username,
    detail: { requested_id: param },
  });
  return res.json({ transaction: tx });
});

const transferSchema = Joi.object({
  to_username: Joi.string().alphanum().min(2).max(32).required(),
  amount: Joi.number().integer().min(1000).max(100000000).required(),
  memo: Joi.string().max(120).default("Internal transfer"),
});

app.post("/api/transactions/transfer", authenticateJwt, (req, res) => {
  const { error, value } = transferSchema.validate(req.body || {});
  if (error) {
    return res.status(400).json({ error: error.details[0].message });
  }

  let nextId;
  let pubId;
  let newBalance;
  let senderUsername;
  let receiverUsername;

  db.exec("BEGIN IMMEDIATE");
  let txOpen = true;
  try {
    const sender = stmts.findSenderById.get(req.user.id);
    const receiver = stmts.findRecipientByUsername.get(value.to_username);
    if (!sender || !receiver || sender.id === receiver.id) {
      db.exec("ROLLBACK");
      txOpen = false;
      return res.status(400).json({ error: "Invalid sender or recipient" });
    }

    const debited = stmts.debitUserAtomic.run(
      value.amount,
      sender.id,
      value.amount
    );
    if (debited.changes !== 1) {
      db.exec("ROLLBACK");
      txOpen = false;
      return res.status(400).json({ error: "Insufficient funds" });
    }

    stmts.creditUser.run(value.amount, receiver.id);

    const maxRow = stmts.maxTxId.get();
    nextId = maxRow.max_id + 1;
    pubId = uuidv4();
    senderUsername = sender.username;
    receiverUsername = receiver.username;

    stmts.insertTx.run(
      nextId,
      pubId,
      sender.id,
      `PAYHUB-${sender.username.toUpperCase()}`,
      `PAYHUB-${receiver.username.toUpperCase()}`,
      value.amount,
      value.memo,
      new Date().toISOString()
    );

    newBalance = stmts.findSenderById.get(sender.id).balance;
    db.exec("COMMIT");
    txOpen = false;
  } catch (err) {
    if (txOpen) {
      try {
        db.exec("ROLLBACK");
      } catch {
        // ignore rollback error
      }
    }
    throw err;
  }

  writeSecurityLog({
    req,
    status: 201,
    event_type: "TRANSFER_COMPLETED",
    user_id: senderUsername,
    detail: { to: receiverUsername, amount: value.amount, tx_id: nextId },
  });

  return res.status(201).json({
    message: "Transfer successful",
    transaction_id: nextId,
    public_id: pubId,
    new_balance: newBalance,
  });
});

// 4. Admin Audit Endpoint (Target for JWT Forgery / Mass Assignment Privilege Escalation)
app.get("/api/admin/audit", authenticateJwt, (req, res) => {
  // Check both JWT role AND (in patched mode) live DB role so stale/elevated tokens can't bypass DB state
  let effectiveRole = req.user.role;
  if (SECURITY_MODE === "patched" && req.user.id) {
    const dbUser = stmts.findUserRoleById.get(req.user.id);
    if (!dbUser || dbUser.role !== "admin") {
      effectiveRole = dbUser ? dbUser.role : "none";
    }
  }

  if (effectiveRole !== "admin") {
    writeSecurityLog({
      req,
      status: 403,
      event_type: "ADMIN_ACCESS_DENIED",
      level: "HIGH",
      user_id: req.user.username || "unknown",
      detail: { role: effectiveRole },
    });
    return res
      .status(403)
      .json({ error: "Forbidden: Administrator role required" });
  }

  const users = stmts.findAuditUsers.all();

  writeSecurityLog({
    req,
    status: 200,
    event_type: "ADMIN_AUDIT_ACCESSED",
    level: "WARN",
    user_id: req.user.username || "forged-admin",
    detail: { user_count: users.length },
  });

  return res.json({
    message: "Confidential Admin Audit Snapshot",
    accessed_by: req.user,
    users,
  });
});

// 404 fallback for unknown API routes
app.use((_req, res) => {
  res.status(404).json({ error: "Endpoint not found" });
});

// JSON parse error & safe global error handler (never leaks stack traces)
app.use((err, _req, res, _next) => {
  if (err && err.type === "entity.parse.failed") {
    return res.status(400).json({ error: "Malformed JSON request body" });
  }
  return res.status(500).json({ error: "Internal server error" });
});

const server = app.listen(PORT, BIND_HOST, () => {
  console.log(
    `[rest-api-service] Listening on http://${BIND_HOST}:${PORT} (SECURITY_MODE=${SECURITY_MODE})`
  );
});

function shutdown() {
  server.close();
  try {
    db.close();
  } catch {
    // ignore close errors
  }
  try {
    fs.closeSync(logFd);
  } catch {
    // ignore close errors
  }
  process.exit(0);
}

process.on("SIGINT", shutdown);
process.on("SIGTERM", shutdown);
