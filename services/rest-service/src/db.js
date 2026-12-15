const path = require("node:path");
const fs = require("node:fs");
const { DatabaseSync } = require("node:sqlite");
const bcrypt = require("bcryptjs");
const { v4: uuidv4 } = require("uuid");

const DEFAULT_DB_PATH =
  process.env.DB_PATH || path.join(__dirname, "..", "data", "payhub.db");

function initDatabase() {
  fs.mkdirSync(path.dirname(DEFAULT_DB_PATH), { recursive: true });
  const db = new DatabaseSync(DEFAULT_DB_PATH);

  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      public_id TEXT NOT NULL UNIQUE,
      username TEXT NOT NULL UNIQUE,
      password_plain TEXT NOT NULL,
      password_hash TEXT NOT NULL,
      full_name TEXT NOT NULL,
      email TEXT NOT NULL,
      phone TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'user',
      balance INTEGER NOT NULL DEFAULT 0,
      failed_attempts INTEGER NOT NULL DEFAULT 0,
      locked_until INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS transactions (
      id INTEGER PRIMARY KEY,
      public_id TEXT NOT NULL UNIQUE,
      owner_id INTEGER NOT NULL,
      sender_account TEXT NOT NULL,
      receiver_account TEXT NOT NULL,
      amount INTEGER NOT NULL,
      currency TEXT NOT NULL DEFAULT 'VND',
      status TEXT NOT NULL,
      secret_memo TEXT NOT NULL,
      created_at TEXT NOT NULL,
      FOREIGN KEY (owner_id) REFERENCES users(id)
    );

    CREATE INDEX IF NOT EXISTS idx_transactions_owner_id
      ON transactions(owner_id);

    CREATE TABLE IF NOT EXISTS revoked_tokens (
      jti TEXT PRIMARY KEY,
      revoked_at TEXT NOT NULL,
      expires_at INTEGER NOT NULL DEFAULT 0
    );
  `);

  const cols = db.prepare("PRAGMA table_info(revoked_tokens)").all();
  if (!cols.some((c) => c.name === "expires_at")) {
    db.exec(
      "ALTER TABLE revoked_tokens ADD COLUMN expires_at INTEGER NOT NULL DEFAULT 0;"
    );
  }

  const userCount = db.prepare("SELECT COUNT(*) AS cnt FROM users").get().cnt;
  if (userCount === 0) {
    seedData(db);
  }

  return db;
}

function seedData(db) {
  const now = new Date().toISOString();
  const insertUser = db.prepare(`
    INSERT INTO users (public_id, username, password_plain, password_hash, full_name, email, phone, role, balance, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const users = [
    ["adm-0001-uuid", "admin", "Admin@PayHub2026", "Quản trị viên PayHub", "admin@payhub.vn", "0900000001", "admin", 500000000],
    ["usr-1001-uuid", "alice", "Alice@123", "Nguyễn Minh Anh", "alice@payhub.vn", "0912345678", "user", 25000000],
    ["usr-1002-uuid", "bob", "Bob@456", "Trần Quốc Bảo", "bob@payhub.vn", "0987654321", "user", 18500000],
    ["usr-1003-uuid", "charlie", "123456", "Lê Hoàng Nam", "charlie@payhub.vn", "0933221100", "user", 10000000],
  ];

  for (const [pubId, username, pwd, fullName, email, phone, role, balance] of users) {
    const hash = bcrypt.hashSync(pwd, 10);
    insertUser.run(pubId, username, pwd, hash, fullName, email, phone, role, balance, now);
  }

  const insertTx = db.prepare(`
    INSERT INTO transactions (id, public_id, owner_id, sender_account, receiver_account, amount, currency, status, secret_memo, created_at)
    VALUES (?, ?, ?, ?, ?, ?, 'VND', ?, ?, ?)
  `);

  const txs = [
    [1001, uuidv4(), 2, "PAYHUB-ALICE-001", "PAYHUB-MERCHANT-88", 1500000, "COMPLETED", "Thanh toán hóa đơn điện tử #INV-001", "2026-11-25T08:30:00Z"],
    [1002, uuidv4(), 2, "PAYHUB-ALICE-001", "PAYHUB-CHARLIE-03", 750000, "COMPLETED", "Chuyển tiền nội bộ cho Charlie", "2026-11-26T10:15:00Z"],
    [1003, uuidv4(), 3, "PAYHUB-BOB-002", "VN-BANK-99887766", 12500000, "COMPLETED", "CONFIDENTIAL: Thanh toán hợp đồng đối tác B2B #HD-99", "2026-11-26T14:00:00Z"],
    [1004, uuidv4(), 3, "PAYHUB-BOB-002", "VN-BANK-11223344", 4800000, "COMPLETED", "CONFIDENTIAL: Lương thưởng quý IV - STK 11223344", "2026-11-27T09:45:00Z"],
    [1005, uuidv4(), 2, "PAYHUB-ALICE-001", "PAYHUB-SHOP-09", 320000, "COMPLETED", "Mua sắm trực tuyến", "2026-11-27T18:20:00Z"],
    [1006, uuidv4(), 3, "PAYHUB-BOB-002", "VN-CARD-445566", 9100000, "COMPLETED", "PRIVATE: Rút tiền thẻ doanh nghiệp", "2026-11-28T11:10:00Z"],
    [1007, uuidv4(), 3, "PAYHUB-BOB-002", "PAYHUB-PARTNER-01", 6300000, "PENDING", "PRIVATE: Tạm ứng dự án Cloud", "2026-11-28T16:40:00Z"],
    [1008, uuidv4(), 3, "PAYHUB-BOB-002", "VN-BANK-778899", 2150000, "COMPLETED", "PRIVATE: Đặt cọc thuê văn phòng", "2026-11-29T07:50:00Z"],
    [1009, uuidv4(), 3, "PAYHUB-BOB-002", "PAYHUB-TAX-VN", 5400000, "COMPLETED", "PRIVATE: Nộp thuế TNDN mã 0109988", "2026-11-29T13:12:00Z"],
    [1010, uuidv4(), 1, "PAYHUB-TREASURY-00", "VN-PARTNER-SETTLE", 250000000, "COMPLETED", "TOP-SECRET: Quyết toán liên ngân hàng API Key 9981", "2026-11-30T06:00:00Z"],
  ];

  for (const row of txs) {
    insertTx.run(...row);
  }
}

function resetDatabase(db) {
  db.exec("DELETE FROM revoked_tokens; DELETE FROM transactions; DELETE FROM users; DELETE FROM sqlite_sequence;");
  seedData(db);
}

module.exports = { initDatabase, resetDatabase };
