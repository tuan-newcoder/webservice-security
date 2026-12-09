import json
import os
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path

from flask import Flask, Response, jsonify

BASE_DIR = Path(__file__).resolve().parent
LOG_DIR = Path(os.environ.get("LOG_DIR", str(BASE_DIR.parent / "logs")))

NGINX_LOG = LOG_DIR / "nginx_access.jsonl"
MODSEC_LOG = LOG_DIR / "modsec_audit.jsonl"
APP_LOG = LOG_DIR / "app_security.jsonl"

app = Flask(__name__)


def read_jsonl(path: Path, limit: int = 2000) -> list[dict]:
    if not path.exists():
        return []
    records = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return records[-limit:]


def parse_ts(ts_str: str) -> float:
    if not ts_str:
        return 0.0
    try:
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def evaluate_correlation_rules(nginx_logs: list[dict], modsec_logs: list[dict], app_logs: list[dict]) -> dict:
    alerts = []
    rule_counts = Counter()

    # Rule 1: API Brute-Force (OWASP API4) - >= 8 failed/throttled login attempts per IP in 60s
    login_attempts_by_ip = defaultdict(list)
    for ev in nginx_logs:
        if ev.get("uri_path") == "/api/auth/login" and ev.get("status") in (401, 423, 429):
            login_attempts_by_ip[ev.get("src_ip", "127.0.0.1")].append(ev)
    for ev in app_logs:
        if ev.get("uri_path") == "/api/auth/login" and ev.get("event_type") in ("ACCOUNT_LOCKOUT_TRIGGERED", "ACCOUNT_LOCKED_BLOCKED"):
            login_attempts_by_ip[ev.get("src_ip", "127.0.0.1")].append(ev)

    for src_ip, events in login_attempts_by_ip.items():
        if len(events) >= 8:
            latest = events[-1]
            rule_counts["API_Brute_Force"] += 1
            blocked_429 = sum(1 for e in events if e.get("status") == 429)
            alerts.append({
                "timestamp": latest.get("timestamp"),
                "rule_id": "RULE-01",
                "rule_name": "API_Brute_Force",
                "owasp": "API4:2023",
                "severity": "HIGH",
                "src_ip": src_ip,
                "user_id": latest.get("user_id", "multiple"),
                "uri_path": "/api/auth/login",
                "layer": "Edge Rate Limit + App Lockout" if blocked_429 else "Application",
                "count": len(events),
                "summary": f"{len(events)} failed/throttled login attempts ({blocked_429} blocked with HTTP 429)",
            })

    # Rule 2: BOLA / ID Enumeration (OWASP API1) - >= 5 unique transaction IDs probed
    bola_by_actor = defaultdict(list)
    for ev in app_logs:
        uri = ev.get("uri_path", "")
        if uri.startswith("/api/transactions/") and (
            ev.get("status") in (403, 404)
            or ev.get("event_type") in ("BOLA_DATA_EXPOSURE", "BOLA_ACCESS_DENIED")
        ):
            actor = (ev.get("src_ip", "127.0.0.1"), ev.get("user_id", "unknown"))
            bola_by_actor[actor].append(ev)

    for (src_ip, user_id), events in bola_by_actor.items():
        unique_paths = {e.get("uri_path") for e in events}
        if len(unique_paths) >= 5:
            latest = events[-1]
            denied_cnt = sum(1 for e in events if e.get("status") == 403)
            rule_counts["BOLA_ID_Enumeration"] += 1
            alerts.append({
                "timestamp": latest.get("timestamp"),
                "rule_id": "RULE-02",
                "rule_name": "BOLA_ID_Enumeration",
                "owasp": "API1:2023",
                "severity": "HIGH",
                "src_ip": src_ip,
                "user_id": user_id,
                "uri_path": "/api/transactions/*",
                "layer": "Application RBAC" if denied_cnt else "Vulnerable Endpoint Exposed",
                "count": len(events),
                "summary": f"Probed {len(unique_paths)} transaction IDs ({denied_cnt} blocked with HTTP 403)",
            })

    # Rule 3: Mass Assignment (OWASP API3)
    for ev in app_logs:
        etype = ev.get("event_type", "")
        if etype in ("MASS_ASSIGNMENT_ATTEMPT", "MASS_ASSIGNMENT_EXPLOIT_SUCCEEDED"):
            rule_counts["Mass_Assignment_Attempt"] += 1
            forbidden = ev.get("detail", {}).get("forbidden_fields") or ev.get("detail", {}).get("sensitive_fields") or []
            alerts.append({
                "timestamp": ev.get("timestamp"),
                "rule_id": "RULE-03",
                "rule_name": "Mass_Assignment_Attempt",
                "owasp": "API3:2023",
                "severity": "HIGH" if etype == "MASS_ASSIGNMENT_ATTEMPT" else "CRITICAL",
                "src_ip": ev.get("src_ip", "127.0.0.1"),
                "user_id": ev.get("user_id", "unknown"),
                "uri_path": ev.get("uri_path"),
                "layer": "App DTO Whitelist" if ev.get("status") == 400 else "App Exploited",
                "count": 1,
                "summary": f"Restricted fields submitted: {', '.join(forbidden) or 'role/balance'} (HTTP {ev.get('status')})",
            })

    # Rule 4: JWT Forgery / Bypass (OWASP API2)
    for ev in app_logs:
        etype = ev.get("event_type", "")
        if etype in ("JWT_ALG_NONE_ACCEPTED", "JWT_ALG_MISMATCH", "JWT_INVALID_SIGNATURE", "JWT_TOKEN_REVOKED"):
            rule_counts["JWT_Forgery_Bypass"] += 1
            alerts.append({
                "timestamp": ev.get("timestamp"),
                "rule_id": "RULE-04",
                "rule_name": "JWT_Forgery_Bypass",
                "owasp": "API2:2023",
                "severity": "CRITICAL",
                "src_ip": ev.get("src_ip", "127.0.0.1"),
                "user_id": ev.get("user_id", "forged"),
                "uri_path": ev.get("uri_path"),
                "layer": "App JWT Verifier" if ev.get("status") == 401 else "App Exploited",
                "count": 1,
                "summary": f"{etype} on {ev.get('uri_path')} (HTTP {ev.get('status')})",
            })

    # Rule 5: XXE & XML Bomb (SOAP/XML - OWASP API8 & API4)
    for ev in modsec_logs:
        rule_ids = [r.get("rule_id") for r in ev.get("matched_rules", [])]
        if any(rid in ("999100", "999101") for rid in rule_ids):
            rule_counts["XXE_XML_Bomb_Attack"] += 1
            alerts.append({
                "timestamp": ev.get("timestamp"),
                "rule_id": "RULE-05",
                "rule_name": "XXE_XML_Bomb_Attack",
                "owasp": "API8:2023 / XML",
                "severity": "CRITICAL",
                "src_ip": ev.get("src_ip", "127.0.0.1"),
                "user_id": "soap-client",
                "uri_path": ev.get("uri_path"),
                "layer": f"ModSecurity WAF ({ev.get('action')})",
                "count": 1,
                "summary": f"WAF Rules {','.join(rule_ids)} matched on SOAP/XML payload",
            })

    for ev in app_logs:
        etype = ev.get("event_type", "")
        if etype in ("XXE_EXPLOIT_SUCCEEDED", "XXE_BLOCKED", "XML_BOMB_EXPANSION_OBSERVED", "XML_BOMB_BLOCKED"):
            rule_counts["XXE_XML_Bomb_Attack"] += 1
            alerts.append({
                "timestamp": ev.get("timestamp"),
                "rule_id": "RULE-05",
                "rule_name": "XXE_XML_Bomb_Attack",
                "owasp": "API8:2023 / API4",
                "severity": "CRITICAL",
                "src_ip": ev.get("src_ip", "127.0.0.1"),
                "user_id": ev.get("user_id", "partner-gateway"),
                "uri_path": ev.get("uri_path"),
                "layer": "App XML Parser / XSD" if "BLOCKED" in etype else "App Exploited",
                "count": 1,
                "summary": f"{etype} (HTTP {ev.get('status')}, {ev.get('detail', {}).get('elapsed_ms', 0)} ms)",
            })

    # Rule 6: SQL Injection on API (OWASP API8)
    for ev in modsec_logs:
        rule_ids = [r.get("rule_id") for r in ev.get("matched_rules", [])]
        if "942100" in rule_ids:
            rule_counts["SQL_Injection_Attack"] += 1
            alerts.append({
                "timestamp": ev.get("timestamp"),
                "rule_id": "RULE-06",
                "rule_name": "SQL_Injection_Attack",
                "owasp": "API8:2023",
                "severity": "HIGH",
                "src_ip": ev.get("src_ip", "127.0.0.1"),
                "user_id": "api-client",
                "uri_path": ev.get("uri_path"),
                "layer": f"ModSecurity WAF ({ev.get('action')})",
                "count": 1,
                "summary": "OWASP CRS 942100 SQL Injection signature detected",
            })

    for ev in app_logs:
        etype = ev.get("event_type", "")
        if etype in ("SQLI_AUTH_BYPASS_SUCCEEDED", "SQLI_NEUTRALIZED_BY_PARAM_QUERY"):
            rule_counts["SQL_Injection_Attack"] += 1
            alerts.append({
                "timestamp": ev.get("timestamp"),
                "rule_id": "RULE-06",
                "rule_name": "SQL_Injection_Attack",
                "owasp": "API8:2023",
                "severity": "HIGH" if "NEUTRALIZED" in etype else "CRITICAL",
                "src_ip": ev.get("src_ip", "127.0.0.1"),
                "user_id": ev.get("user_id", "unknown"),
                "uri_path": ev.get("uri_path"),
                "layer": "App Prepared Query" if "NEUTRALIZED" in etype else "App Exploited",
                "count": 1,
                "summary": f"{etype} (HTTP {ev.get('status')})",
            })

    alerts.sort(key=lambda a: parse_ts(a.get("timestamp", "")), reverse=True)
    return {"alerts": alerts, "rule_counts": dict(rule_counts)}


@app.route("/api/siem/summary", methods=["GET"])
def siem_summary():
    nginx_logs = read_jsonl(NGINX_LOG)
    modsec_logs = read_jsonl(MODSEC_LOG)
    app_logs = read_jsonl(APP_LOG)

    corr = evaluate_correlation_rules(nginx_logs, modsec_logs, app_logs)
    waf_blocked = sum(1 for e in modsec_logs if e.get("action") == "BLOCKED")
    rate_limited = sum(1 for e in nginx_logs if e.get("status") == 429)
    app_blocked = sum(
        1
        for e in app_logs
        if e.get("security_mode") == "patched" and e.get("status") in (400, 401, 403, 423)
    )
    status_counts = Counter(str(e.get("status", "unknown")) for e in nginx_logs)
    top_ips = Counter(e.get("src_ip", "127.0.0.1") for e in nginx_logs).most_common(5)

    unified_stream = []
    for e in nginx_logs[-30:]:
        unified_stream.append({
            "timestamp": e.get("timestamp"),
            "source": "nginx_access",
            "src_ip": e.get("src_ip"),
            "method": e.get("method"),
            "uri_path": e.get("uri_path"),
            "status": e.get("status"),
            "event": e.get("waf_action"),
        })
    for e in modsec_logs[-20:]:
        rids = ",".join(r.get("rule_id", "") for r in e.get("matched_rules", []))
        unified_stream.append({
            "timestamp": e.get("timestamp"),
            "source": "modsec_audit",
            "src_ip": e.get("src_ip"),
            "method": e.get("method"),
            "uri_path": e.get("uri_path"),
            "status": 403 if e.get("action") == "BLOCKED" else 200,
            "event": f"{e.get('action')} [Rules:{rids}]",
        })
    for e in app_logs[-30:]:
        unified_stream.append({
            "timestamp": e.get("timestamp"),
            "source": e.get("service"),
            "src_ip": e.get("src_ip"),
            "method": e.get("method"),
            "uri_path": e.get("uri_path"),
            "status": e.get("status"),
            "event": e.get("event_type"),
        })

    unified_stream.sort(key=lambda x: parse_ts(x.get("timestamp", "")), reverse=True)

    return jsonify({
        "kpis": {
            "total_events": len(nginx_logs) + len(modsec_logs) + len(app_logs),
            "nginx_requests": len(nginx_logs),
            "modsec_events": len(modsec_logs),
            "app_security_events": len(app_logs),
            "total_alerts": len(corr["alerts"]),
            "waf_blocked_403": waf_blocked,
            "rate_limited_429": rate_limited,
            "app_blocked": app_blocked,
        },
        "rule_counts": corr["rule_counts"],
        "status_counts": dict(status_counts),
        "top_ips": [{"ip": ip, "count": cnt} for ip, cnt in top_ips],
        "alerts": corr["alerts"][:50],
        "recent_logs": unified_stream[:40],
    })


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <title>PayHub SIEM &amp; SOC Monitoring Dashboard</title>
  <style>
    * { box-sizing: border-box; }
    body { margin: 0; font-family: 'Segoe UI', system-ui, sans-serif; background: #0b1120; color: #e2e8f0; }
    header { background: linear-gradient(90deg, #0f172a, #1e293b); border-bottom: 1px solid #334155; padding: 16px 28px; display: flex; justify-content: space-between; align-items: center; }
    header h1 { margin: 0; font-size: 20px; color: #38bdf8; letter-spacing: 0.3px; }
    header .sub { font-size: 12px; color: #94a3b8; margin-top: 3px; }
    .pill { background: #064e3b; color: #6ee7b7; border: 1px solid #10b981; padding: 5px 12px; border-radius: 999px; font-size: 12px; font-weight: 600; }
    .container { max-width: 1400px; margin: 0 auto; padding: 20px 24px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px; margin-bottom: 20px; }
    .kpi { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 16px; border-top: 3px solid #38bdf8; }
    .kpi.red { border-top-color: #ef4444; }
    .kpi.amber { border-top-color: #f59e0b; }
    .kpi.green { border-top-color: #10b981; }
    .kpi.purple { border-top-color: #a855f7; }
    .kpi .label { font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.5px; }
    .kpi .val { font-size: 30px; font-weight: 700; margin-top: 6px; color: #f8fafc; }
    .two-col { display: grid; grid-template-columns: 1.2fr 1fr; gap: 16px; margin-bottom: 18px; }
    .panel { background: #111827; border: 1px solid #1f2937; border-radius: 10px; padding: 16px; margin-bottom: 18px; }
    .panel h2 { margin: 0 0 12px; font-size: 15px; color: #cbd5e1; border-bottom: 1px solid #1f2937; padding-bottom: 8px; }
    .bar-row { display: flex; align-items: center; margin-bottom: 9px; font-size: 13px; }
    .bar-label { width: 210px; color: #cbd5e1; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .bar-track { flex: 1; background: #1e293b; height: 14px; border-radius: 6px; overflow: hidden; margin: 0 10px; }
    .bar-fill { height: 100%; background: linear-gradient(90deg, #0284c7, #38bdf8); border-radius: 6px; }
    .bar-fill.danger { background: linear-gradient(90deg, #dc2626, #f87171); }
    .bar-num { width: 42px; text-align: right; font-weight: 700; color: #f8fafc; }
    table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #1f2937; }
    th { color: #94a3b8; font-weight: 600; background: #0f172a; }
    .sev { padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; }
    .CRITICAL { background: #7f1d1d; color: #fecaca; }
    .HIGH { background: #7c2d12; color: #fed7aa; }
    .MEDIUM { background: #713f12; color: #fef08a; }
    code { background: #0f172a; padding: 2px 5px; border-radius: 4px; color: #7dd3fc; font-family: Consolas, monospace; }
  </style>
</head>
<body>
  <header>
    <div>
      <h1>PAYHUB SIEM &amp; SOC REAL-TIME MONITORING DASHBOARD</h1>
      <div class="sub">Unified Ingestion: Edge Nginx Access Logs + ModSecurity OWASP CRS Audit Logs + REST/SOAP App Security Logs</div>
    </div>
    <div class="pill">LIVE CORRELATION ENGINE &bull; 6 RULES ACTIVE</div>
  </header>
  <div class="container">
    <div class="kpi-grid">
      <div class="kpi"><div class="label">Total Events Ingested</div><div class="val" id="k-total">0</div></div>
      <div class="kpi red"><div class="label">SIEM Alerts Fired</div><div class="val" id="k-alerts">0</div></div>
      <div class="kpi amber"><div class="label">WAF Blocked (HTTP 403)</div><div class="val" id="k-waf">0</div></div>
      <div class="kpi purple"><div class="label">Rate Limited (HTTP 429)</div><div class="val" id="k-rl">0</div></div>
      <div class="kpi green"><div class="label">App Patched Blocks</div><div class="val" id="k-app">0</div></div>
    </div>

    <div class="two-col">
      <div class="panel">
        <h2>Detection Rule Triggers (SPL / Correlation Rules)</h2>
        <div id="rules-chart"></div>
      </div>
      <div class="panel">
        <h2>HTTP Status Distribution (Edge Gateway)</h2>
        <div id="status-chart"></div>
      </div>
    </div>

    <div class="panel">
      <h2>Real-Time Security Alerts (Sorted by Latest)</h2>
      <table>
        <thead>
          <tr><th>Timestamp</th><th>Rule</th><th>OWASP</th><th>Severity</th><th>Src IP</th><th>Actor</th><th>Defense Layer</th><th>Summary</th></tr>
        </thead>
        <tbody id="alerts-body"></tbody>
      </table>
    </div>

    <div class="panel">
      <h2>Unified Telemetry Stream (Nginx + ModSecurity + REST/SOAP App)</h2>
      <table>
        <thead>
          <tr><th>Timestamp</th><th>Log Source</th><th>Src IP</th><th>Method</th><th>URI Path</th><th>Status</th><th>Event / Action</th></tr>
        </thead>
        <tbody id="logs-body"></tbody>
      </table>
    </div>
  </div>
  <script>
    const ALL_RULES = [
      ["API_Brute_Force", "RULE-01: API Brute-Force (API4)"],
      ["BOLA_ID_Enumeration", "RULE-02: BOLA Enumeration (API1)"],
      ["Mass_Assignment_Attempt", "RULE-03: Mass Assignment (API3)"],
      ["JWT_Forgery_Bypass", "RULE-04: JWT Forgery/Bypass (API2)"],
      ["XXE_XML_Bomb_Attack", "RULE-05: XXE & XML Bomb (SOAP/API8)"],
      ["SQL_Injection_Attack", "RULE-06: SQL Injection (API8)"]
    ];

    function renderBars(elId, items, danger=false) {
      const maxVal = Math.max(1, ...items.map(i => i[1]));
      document.getElementById(elId).innerHTML = items.map(([label, val]) => {
        const pct = Math.round((val / maxVal) * 100);
        return `<div class="bar-row"><div class="bar-label">${label}</div><div class="bar-track"><div class="bar-fill ${danger?'danger':''}" style="width:${pct}%"></div></div><div class="bar-num">${val}</div></div>`;
      }).join("");
    }

    async function refresh() {
      const res = await fetch("api/siem/summary");
      const data = await res.json();
      document.getElementById("k-total").textContent = data.kpis.total_events;
      document.getElementById("k-alerts").textContent = data.kpis.total_alerts;
      document.getElementById("k-waf").textContent = data.kpis.waf_blocked_403;
      document.getElementById("k-rl").textContent = data.kpis.rate_limited_429;
      document.getElementById("k-app").textContent = data.kpis.app_blocked;

      const ruleItems = ALL_RULES.map(([k, label]) => [label, data.rule_counts[k] || 0]);
      renderBars("rules-chart", ruleItems, true);

      const statusItems = Object.entries(data.status_counts).sort((a,b)=>b[1]-a[1]).map(([k,v])=>[`HTTP ${k}`, v]);
      renderBars("status-chart", statusItems, false);

      document.getElementById("alerts-body").innerHTML = data.alerts.slice(0, 14).map(a => `
        <tr>
          <td>${(a.timestamp||"").slice(11,19)}</td>
          <td><code>${a.rule_name}</code></td>
          <td>${a.owasp}</td>
          <td><span class="sev ${a.severity}">${a.severity}</span></td>
          <td>${a.src_ip}</td>
          <td>${a.user_id}</td>
          <td>${a.layer}</td>
          <td>${a.summary}</td>
        </tr>
      `).join("");

      document.getElementById("logs-body").innerHTML = data.recent_logs.slice(0, 15).map(l => `
        <tr>
          <td>${(l.timestamp||"").slice(11,19)}</td>
          <td><code>${l.source}</code></td>
          <td>${l.src_ip}</td>
          <td>${l.method}</td>
          <td><code>${l.uri_path}</code></td>
          <td><strong>${l.status}</strong></td>
          <td>${l.event}</td>
        </tr>
      `).join("");
    }
    refresh();
    setInterval(refresh, 3000);
  </script>
</body>
</html>
"""


@app.route("/", methods=["GET"])
def dashboard():
    return Response(DASHBOARD_HTML, mimetype="text/html; charset=utf-8")


if __name__ == "__main__":
    host = os.environ.get("BIND_HOST", "127.0.0.1")
    port = int(os.environ.get("SIEM_PORT", "8000"))
    print(f"[siem-soc-light] SIEM Dashboard listening on http://{host}:{port}")
    app.run(host=host, port=port, threaded=True)
