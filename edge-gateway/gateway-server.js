const fs = require("node:fs");
const path = require("node:path");
const http = require("node:http");
const https = require("node:https");
const crypto = require("node:crypto");

const HTTPS_PORT = parseInt(process.env.GATEWAY_HTTPS_PORT || "8443", 10);
const HTTP_PORT = parseInt(process.env.GATEWAY_HTTP_PORT || "8080", 10);
const BIND_HOST = process.env.BIND_HOST || "127.0.0.1";

const REST_TARGET = {
  host: process.env.REST_HOST || "127.0.0.1",
  port: parseInt(process.env.REST_INTERNAL_PORT || "3000", 10),
};
const SOAP_TARGET = {
  host: process.env.SOAP_HOST || "127.0.0.1",
  port: parseInt(process.env.SOAP_INTERNAL_PORT || "3001", 10),
};
const SIEM_TARGET = {
  host: process.env.SIEM_HOST || "127.0.0.1",
  port: parseInt(process.env.SIEM_PORT || "8000", 10),
};

const WAF_MODE = process.env.WAF_MODE || "DetectionOnly"; // DetectionOnly | On
const RATE_LIMIT_ENABLED =
  String(process.env.RATE_LIMIT_ENABLED || "false").toLowerCase() === "true";

const LOG_DIR =
  process.env.LOG_DIR || path.join(__dirname, "..", "logs");
const NGINX_ACCESS_LOG = path.join(LOG_DIR, "nginx_access.jsonl");
const MODSEC_AUDIT_LOG = path.join(LOG_DIR, "modsec_audit.jsonl");

const CERT_DIR = path.join(__dirname, "certs");
const TLS_OPTIONS = {
  key: fs.readFileSync(path.join(CERT_DIR, "server.key")),
  cert: fs.readFileSync(path.join(CERT_DIR, "server.crt")),
  minVersion: "TLSv1.2",
  ciphers: [
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_GCM_SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES128-GCM-SHA256",
  ].join(":"),
};

fs.mkdirSync(LOG_DIR, { recursive: true });

// Sliding-window Rate Limiter (5 req/min + burst=3 => max 8 req per 60s window for login)
const rateBuckets = new Map();

function checkRateLimit(srcIp, uriPath) {
  if (!RATE_LIMIT_ENABLED) {
    return { limited: false };
  }
  const isLogin = uriPath === "/api/auth/login";
  const maxPerMinute = isLogin ? 8 : 120; // 5 req/min + burst 3 = 8 requests on login
  const windowMs = 60_000;
  const key = `${srcIp}:${isLogin ? "login" : "general"}`;
  const now = Date.now();
  const timestamps = (rateBuckets.get(key) || []).filter((t) => now - t < windowMs);
  if (timestamps.length >= maxPerMinute) {
    rateBuckets.set(key, timestamps);
    return { limited: true, limit: maxPerMinute, count: timestamps.length };
  }
  timestamps.push(now);
  rateBuckets.set(key, timestamps);
  return { limited: false, limit: maxPerMinute, count: timestamps.length };
}

// ModSecurity OWASP CRS Compatible Inspection Rules
const WAF_RULES = [
  {
    rule_id: "999100",
    category: "XXE_DTD_INJECTION",
    owasp: "API8:2023",
    severity: "CRITICAL",
    score: 5,
    msg: "XXE / DTD Declaration (<!DOCTYPE or <!ENTITY) detected in payload",
    regex: /<!\s*(DOCTYPE|ENTITY)\b/i,
  },
  {
    rule_id: "999101",
    category: "XXE_EXTERNAL_URI",
    owasp: "API8:2023",
    severity: "CRITICAL",
    score: 5,
    msg: "External Entity URI scheme (SYSTEM/PUBLIC file:// or http://) detected",
    regex: /\b(SYSTEM|PUBLIC)\s+["'](file|http|https|ftp|php|expect):\/\//i,
  },
  {
    rule_id: "942100",
    category: "SQL_INJECTION",
    owasp: "API8:2023",
    severity: "CRITICAL",
    score: 5,
    msg: "OWASP CRS 942100: SQL Injection Attack Detected via libinjection pattern",
    regex: /('(\s*--|\s*#|\s*\/\*|\s+OR\s+['"0-9]|\s+UNION\s+SELECT)|\bUNION\s+ALL\s+SELECT\b|\bSLEEP\s*\(\s*\d+\s*\)|1\s*=\s*1\s*--)/i,
  },
  {
    rule_id: "941100",
    category: "XSS_ATTACK",
    owasp: "API8:2023",
    severity: "CRITICAL",
    score: 5,
    msg: "OWASP CRS 941100: Cross-Site Scripting (XSS) payload detected",
    regex: /(<\s*script\b|onerror\s*=|onload\s*=|javascript\s*:)/i,
  },
  {
    rule_id: "932100",
    category: "RCE_COMMAND_INJECTION",
    owasp: "API8:2023",
    severity: "CRITICAL",
    score: 5,
    msg: "OWASP CRS 932100: Remote Command Execution pattern detected",
    regex: /(;\s*(cat|ls|id|whoami|nc|bash|sh)\b|\$\([^)]+\))/i,
  },
];

function evaluateModSecurity(uriPath, query, bodyText) {
  const targetSurface = `${uriPath}?${query}\n${bodyText}`;
  const matchedRules = [];
  let anomalyScore = 0;

  for (const rule of WAF_RULES) {
    if (rule.regex.test(targetSurface)) {
      matchedRules.push({
        rule_id: rule.rule_id,
        category: rule.category,
        owasp: rule.owasp,
        severity: rule.severity,
        msg: rule.msg,
      });
      anomalyScore += rule.score;
    }
  }
  return { matchedRules, anomalyScore };
}

function appendJsonLine(filePath, obj) {
  fs.appendFileSync(filePath, JSON.stringify(obj) + "\n", "utf8");
}

function resolveUpstream(uriPath) {
  if (uriPath.startsWith("/soap")) {
    return { target: SOAP_TARGET, stripPrefix: "" };
  }
  if (uriPath.startsWith("/soc")) {
    return { target: SIEM_TARGET, stripPrefix: "/soc" };
  }
  return { target: REST_TARGET, stripPrefix: "" };
}

function handleGatewayRequest(req, res) {
  const startNs = process.hrtime.bigint();
  const parsedUrl = new URL(req.url, `https://${req.headers.host || "localhost"}`);
  const uriPath = parsedUrl.pathname;
  const query = parsedUrl.search.replace(/^\?/, "");
  const srcIp = (req.headers["x-forwarded-for"] || req.socket.remoteAddress || "127.0.0.1")
    .split(",")[0]
    .trim();
  const txId = crypto.randomBytes(6).toString("hex");
  const sslProtocol = req.socket.getProtocol ? req.socket.getProtocol() : "TLSv1.3";

  // Security Response Headers (HSTS + hardening)
  res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("X-Gateway-Tx-Id", txId);

  const chunks = [];
  let totalBytes = 0;
  const maxBodyBytes = uriPath.startsWith("/soap") ? 64 * 1024 : 1024 * 1024;
  let bodyTooLarge = false;

  req.on("data", (chunk) => {
    totalBytes += chunk.length;
    if (totalBytes > maxBodyBytes) {
      bodyTooLarge = true;
    } else {
      chunks.push(chunk);
    }
  });

  req.on("end", () => {
    const finishAccessLog = (statusCode, bytesSent = 0, wafAction = "PASS") => {
      const elapsedMs = Number(process.hrtime.bigint() - startNs) / 1e6;
      appendJsonLine(NGINX_ACCESS_LOG, {
        timestamp: new Date().toISOString(),
        service: "edge-gateway-nginx",
        tx_id: txId,
        src_ip: srcIp,
        method: req.method,
        uri_path: uriPath,
        query,
        status: statusCode,
        bytes_sent: bytesSent,
        request_time_ms: Number(elapsedMs.toFixed(2)),
        ssl_protocol: sslProtocol,
        waf_mode: WAF_MODE,
        waf_action: wafAction,
        user_agent: req.headers["user-agent"] || "",
      });
    };

    if (bodyTooLarge) {
      const payload = JSON.stringify({
        error: "413 Payload Too Large",
        gateway: "PayHub Edge Gateway",
        limit_bytes: maxBodyBytes,
      });
      res.writeHead(413, { "Content-Type": "application/json" });
      res.end(payload);
      finishAccessLog(413, payload.length, "BODY_LIMIT_BLOCKED");
      return;
    }

    // 1. Rate Limiting Check (OWASP API4)
    const rl = checkRateLimit(srcIp, uriPath);
    if (rl.limited) {
      const payload = JSON.stringify({
        error: "429 Too Many Requests",
        message: "Rate limit exceeded (max 5 req/min + burst 3 on login endpoint)",
        retry_after_seconds: 60,
      });
      res.writeHead(429, {
        "Content-Type": "application/json",
        "Retry-After": "60",
      });
      res.end(payload);
      finishAccessLog(429, payload.length, "RATE_LIMIT_BLOCKED");
      return;
    }

    const bodyBuf = Buffer.concat(chunks);
    const bodyText = bodyBuf.toString("utf8");

    // 2. ModSecurity OWASP CRS Inspection (skip SOC UI assets)
    if (!uriPath.startsWith("/soc")) {
      const { matchedRules, anomalyScore } = evaluateModSecurity(uriPath, query, bodyText);
      if (matchedRules.length > 0) {
        const shouldBlock = WAF_MODE.toLowerCase() === "on" && anomalyScore >= 5;
        const action = shouldBlock ? "BLOCKED" : "DETECTED_ONLY";

        appendJsonLine(MODSEC_AUDIT_LOG, {
          timestamp: new Date().toISOString(),
          service: "modsecurity-waf",
          tx_id: txId,
          src_ip: srcIp,
          method: req.method,
          uri_path: uriPath,
          waf_mode: WAF_MODE,
          action,
          anomaly_score: anomalyScore,
          matched_rules: matchedRules,
          payload_snippet: bodyText.slice(0, 240),
        });

        if (shouldBlock) {
          const blockBody = JSON.stringify({
            error: "403 Forbidden - Blocked by ModSecurity WAF (OWASP CRS)",
            tx_id: txId,
            anomaly_score: anomalyScore,
            matched_rules: matchedRules.map((r) => ({
              rule_id: r.rule_id,
              category: r.category,
              msg: r.msg,
            })),
          });
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(blockBody);
          finishAccessLog(403, blockBody.length, "WAF_BLOCKED");
          return;
        }
      }
    }

    // 3. Reverse Proxy to Internal Backend
    const { target, stripPrefix } = resolveUpstream(uriPath);
    let forwardPath = req.url;
    if (stripPrefix && forwardPath.startsWith(stripPrefix)) {
      forwardPath = forwardPath.slice(stripPrefix.length) || "/";
    }

    const headers = { ...req.headers };
    headers["x-forwarded-for"] = srcIp;
    headers["x-forwarded-proto"] = "https";
    headers["x-gateway-tx-id"] = txId;
    headers["host"] = `${target.host}:${target.port}`;
    if (bodyBuf.length > 0) {
      headers["content-length"] = String(bodyBuf.length);
    }

    const proxyReq = http.request(
      {
        hostname: target.host,
        port: target.port,
        path: forwardPath,
        method: req.method,
        headers,
        timeout: 15000,
      },
      (proxyRes) => {
        const resChunks = [];
        proxyRes.on("data", (c) => resChunks.push(c));
        proxyRes.on("end", () => {
          const outBuf = Buffer.concat(resChunks);
          res.writeHead(proxyRes.statusCode || 502, proxyRes.headers);
          res.end(outBuf);
          finishAccessLog(proxyRes.statusCode || 502, outBuf.length, "ALLOWED");
        });
      }
    );

    proxyReq.on("error", (err) => {
      const errBody = JSON.stringify({ error: "502 Bad Gateway", detail: err.message });
      res.writeHead(502, { "Content-Type": "application/json" });
      res.end(errBody);
      finishAccessLog(502, errBody.length, "UPSTREAM_ERROR");
    });

    if (bodyBuf.length > 0) {
      proxyReq.write(bodyBuf);
    }
    proxyReq.end();
  });
}

// HTTP -> HTTPS 301 Redirect Server
const httpRedirectServer = http.createServer((req, res) => {
  const hostOnly = (req.headers.host || "localhost").split(":")[0];
  res.writeHead(301, {
    Location: `https://${hostOnly}:${HTTPS_PORT}${req.url}`,
  });
  res.end();
});

const httpsServer = https.createServer(TLS_OPTIONS, handleGatewayRequest);

httpsServer.listen(HTTPS_PORT, BIND_HOST, () => {
  console.log(
    `[edge-gateway-waf] HTTPS TLS1.2/1.3 listening on https://${BIND_HOST}:${HTTPS_PORT} (WAF_MODE=${WAF_MODE}, RATE_LIMIT=${RATE_LIMIT_ENABLED})`
  );
});

httpRedirectServer.listen(HTTP_PORT, BIND_HOST, () => {
  console.log(
    `[edge-gateway-waf] HTTP->HTTPS redirect listening on http://${BIND_HOST}:${HTTP_PORT}`
  );
});
