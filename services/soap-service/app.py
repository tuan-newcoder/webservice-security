import codecs
import hmac
import json
import os
import re
import threading
import time
import tracemalloc
import xml.dom.minidom as minidom
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from flask import Flask, Response, jsonify, request
from lxml import etree

BASE_DIR = Path(__file__).resolve().parent
SANDBOX_DIR = (BASE_DIR / "sandbox_secrets").resolve()
WSDL_PATH = BASE_DIR / "payhub-partner.wsdl"
XSD_PATH = BASE_DIR / "payhub-partner.xsd"

DEFAULT_LOG_PATH = Path(
    os.environ.get(
        "APP_LOG_PATH",
        str(BASE_DIR.parent.parent / "logs" / "app_security.jsonl"),
    )
)

MAX_SOAP_BODY_BYTES = 64 * 1024
SOAP_NS = "http://schemas.xmlsoap.org/soap/envelope/"
PAY_NS = "http://payhub.vn/partner/soap"

LOG_LOCK = threading.Lock()
TRACEMALLOC_LOCK = threading.Lock()

MOCK_INVOICES = {
    "INV-2026-001": {
        "partnerCode": "BANK_VN_01",
        "amount": "15500000",
        "currency": "VND",
        "status": "PAID",
        "settledAt": "2026-11-28T09:15:00Z",
    },
    "INV-2026-002": {
        "partnerCode": "BANK_VN_02",
        "amount": "4200000",
        "currency": "VND",
        "status": "PENDING",
        "settledAt": "2026-11-29T14:22:00Z",
    },
    "INV-2026-003": {
        "partnerCode": "FIN_PARTNER_03",
        "amount": "89000000",
        "currency": "VND",
        "status": "VERIFIED",
        "settledAt": "2026-11-30T08:00:00Z",
    },
}

MOCK_TRANSACTIONS = {
    "TX-1001": {"status": "MATCHED", "ledgerAmount": "1500000.00"},
    "TX-1002": {"status": "MATCHED", "ledgerAmount": "3250000.00"},
    "TX-1003": {"status": "MISMATCH", "ledgerAmount": "950000.00"},
}

app = Flask(__name__)


def get_security_mode() -> str:
    return os.environ.get("SECURITY_MODE", "vulnerable").strip().lower()


def get_partner_key() -> str:
    return os.environ.get("SOAP_PARTNER_KEY", "PARTNER_LAB_KEY")


def is_authorized_partner() -> bool:
    provided = request.headers.get("X-Partner-Key", "")
    expected = get_partner_key()
    return bool(provided) and hmac.compare_digest(provided, expected)


def write_security_log(
    src_ip: str,
    method: str,
    uri_path: str,
    status: int,
    event_type: str,
    detail: dict,
    level: str = "INFO",
    user_id: str = "partner-gateway",
) -> None:
    tx_id = None
    try:
        tx_id = request.headers.get("X-Gateway-Tx-Id")
    except RuntimeError:
        tx_id = None

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "service": "soap-xml-service",
        "tx_id": tx_id,
        "level": level,
        "src_ip": src_ip,
        "user_id": user_id,
        "method": method,
        "uri_path": uri_path,
        "status": status,
        "event_type": event_type,
        "security_mode": get_security_mode(),
        "detail": detail,
    }
    line = json.dumps(record, ensure_ascii=False) + "\n"
    with LOG_LOCK:
        DEFAULT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
        with open(DEFAULT_LOG_PATH, "a", encoding="utf-8") as fh:
            fh.write(line)


@contextmanager
def measure_memory(enabled: bool):
    stats = {"peak_kb": 0.0}
    if not enabled:
        yield stats
        return
    with TRACEMALLOC_LOCK:
        tracemalloc.start()
        try:
            yield stats
        finally:
            try:
                _, peak_mem = tracemalloc.get_traced_memory()
                stats["peak_kb"] = round(peak_mem / 1024, 2)
            finally:
                tracemalloc.stop()


def decode_xml_text(raw_bytes: bytes) -> str:
    if raw_bytes.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return raw_bytes.decode("utf-32", errors="replace")
    if raw_bytes.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw_bytes.decode("utf-16", errors="replace")
    return raw_bytes.decode("utf-8", errors="replace")


class SandboxLabResolver(etree.Resolver):
    """
    Safe laboratory resolver for Vulnerable Mode:
    Allows XXE demonstration against virtualized container paths (/etc/passwd)
    and files strictly inside SANDBOX_DIR without ever reading host files.
    """

    VIRTUAL_MAP = {
        "file:///etc/passwd": SANDBOX_DIR / "etc_passwd",
        "file://localhost/etc/passwd": SANDBOX_DIR / "etc_passwd",
        "file:///app/sandbox_secrets/etc_passwd": SANDBOX_DIR / "etc_passwd",
        "file:///app/sandbox_secrets/partner_db_config.env": SANDBOX_DIR / "partner_db_config.env",
    }

    def resolve(self, system_url, public_id, context):
        if not system_url:
            return None
        normalized = system_url.strip()
        if normalized in self.VIRTUAL_MAP:
            target = self.VIRTUAL_MAP[normalized]
            return self.resolve_string(target.read_text(encoding="utf-8"), context)

        if normalized.startswith("file:///"):
            candidate_raw = normalized.replace("file:///", "", 1)
            candidate_path = Path(candidate_raw).resolve()
            if candidate_path == SANDBOX_DIR or SANDBOX_DIR in candidate_path.parents:
                if candidate_path.is_file():
                    return self.resolve_string(
                        candidate_path.read_text(encoding="utf-8"), context
                    )

        # Simulated SSRF target against local metadata simulation only
        if normalized.startswith("http://169.254.169.254/"):
            simulated_meta = (
                '{"instance-id":"i-payhub-lab-01","iam-role":"payhub-partner-role",'
                '"note":"Simulated SSRF metadata response inside Lab Sandbox"}'
            )
            return self.resolve_string(simulated_meta, context)

        # Refuse any real host file outside sandbox_secrets
        return self.resolve_string(
            "[LAB-SANDBOX-GUARD: External host path blocked for host safety]", context
        )


def load_xsd_schema() -> etree.XMLSchema:
    parser = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)
    xsd_doc = etree.parse(str(XSD_PATH), parser)
    return etree.XMLSchema(xsd_doc)


XSD_SCHEMA = load_xsd_schema()


def soap_response_xml(body_inner: str) -> Response:
    envelope = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" '
        'xmlns:pay="http://payhub.vn/partner/soap">'
        "<soapenv:Header/>"
        f"<soapenv:Body>{body_inner}</soapenv:Body>"
        "</soapenv:Envelope>"
    )
    return Response(envelope, status=200, mimetype="text/xml; charset=utf-8")


def soap_fault_xml(fault_code: str, fault_string: str, status_code: int = 400) -> Response:
    envelope = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">'
        "<soapenv:Body>"
        "<soapenv:Fault>"
        f"<faultcode>{escape(fault_code)}</faultcode>"
        f"<faultstring>{escape(fault_string)}</faultstring>"
        "</soapenv:Fault>"
        "</soapenv:Body>"
        "</soapenv:Envelope>"
    )
    return Response(envelope, status=status_code, mimetype="text/xml; charset=utf-8")


def get_client_ip() -> str:
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    return forwarded or request.remote_addr or "127.0.0.1"


def extract_text(node, tag_local_name: str, default: str = "") -> str:
    if node is None:
        return default
    found = node.xpath(f".//*[local-name()='{tag_local_name}']")
    if found and found[0].text is not None:
        return found[0].text
    return default


@app.route("/soap/health", methods=["GET"])
def health():
    return jsonify(
        {
            "status": "ok",
            "service": "soap-xml-service",
            "security_mode": get_security_mode(),
        }
    )


@app.route("/soap/wsdl", methods=["GET"])
def get_wsdl():
    if get_security_mode() == "patched" and not is_authorized_partner():
        write_security_log(
            get_client_ip(),
            "GET",
            "/soap/wsdl",
            403,
            "WSDL_ENUMERATION_BLOCKED",
            {"reason": "Valid X-Partner-Key header required for WSDL retrieval in patched mode"},
            level="WARN",
        )
        return jsonify({"error": "WSDL access restricted to authenticated partners"}), 403
    return Response(WSDL_PATH.read_text(encoding="utf-8"), mimetype="text/xml; charset=utf-8")


@app.route("/soap/xsd", methods=["GET"])
def get_xsd():
    if get_security_mode() == "patched" and not is_authorized_partner():
        write_security_log(
            get_client_ip(),
            "GET",
            "/soap/xsd",
            403,
            "XSD_ENUMERATION_BLOCKED",
            {"reason": "Valid X-Partner-Key header required for XSD retrieval in patched mode"},
            level="WARN",
        )
        return jsonify({"error": "XSD access restricted to authenticated partners"}), 403
    return Response(XSD_PATH.read_text(encoding="utf-8"), mimetype="text/xml; charset=utf-8")


@app.route("/soap/invoice", methods=["POST"])
def soap_invoice():
    mode = get_security_mode()
    src_ip = get_client_ip()
    raw_bytes = request.get_data() or b""
    start_time = time.perf_counter()

    if mode == "patched" and len(raw_bytes) > MAX_SOAP_BODY_BYTES:
        elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
        write_security_log(
            src_ip,
            "POST",
            "/soap/invoice",
            413,
            "SOAP_PAYLOAD_TOO_LARGE",
            {
                "payload_bytes": len(raw_bytes),
                "limit_bytes": MAX_SOAP_BODY_BYTES,
                "elapsed_ms": elapsed_ms,
            },
            level="HIGH",
        )
        return soap_fault_xml(
            "soapenv:Client.PayloadTooLarge",
            "SOAP request exceeds 64KB maximum payload size.",
            413,
        )

    raw_text = decode_xml_text(raw_bytes)

    # Check if payload contains DTD / ENTITY / DOCTYPE
    has_doctype = bool(re.search(r"<!\s*DOCTYPE\b", raw_text, re.IGNORECASE))
    has_entity = bool(re.search(r"<!\s*ENTITY\b", raw_text, re.IGNORECASE))
    has_system_or_public = bool(re.search(r"\b(SYSTEM|PUBLIC)\b", raw_text, re.IGNORECASE))

    with measure_memory(enabled=(mode != "patched")) as mem_stats:
        if mode == "patched":
            # 1. Explicit DTD / ENTITY block (Defense in Depth)
            if has_doctype or has_entity:
                elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
                event_name = "XXE_BLOCKED" if has_system_or_public else "XML_BOMB_BLOCKED"
                write_security_log(
                    src_ip,
                    "POST",
                    "/soap/invoice",
                    400,
                    event_name,
                    {
                        "reason": "DOCTYPE and ENTITY declarations are strictly prohibited",
                        "payload_bytes": len(raw_bytes),
                        "elapsed_ms": elapsed_ms,
                    },
                    level="HIGH",
                )
                return soap_fault_xml(
                    "soapenv:Client.SecurityValidation",
                    "Security policy violation: DTD/DOCTYPE and External Entities are disabled.",
                    400,
                )

            # 2. Safe XML parser (resolve_entities=False, load_dtd=False, no_network=True, huge_tree=False)
            try:
                safe_parser = etree.XMLParser(
                    resolve_entities=False,
                    load_dtd=False,
                    no_network=True,
                    huge_tree=False,
                    dtd_validation=False,
                )
                doc = etree.fromstring(raw_bytes, parser=safe_parser)
                # 3. Strict XSD Schema Validation
                XSD_SCHEMA.assertValid(doc)
            except etree.DocumentInvalid as exc:
                elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
                write_security_log(
                    src_ip,
                    "POST",
                    "/soap/invoice",
                    400,
                    "XSD_SCHEMA_VALIDATION_FAILED",
                    {"error": str(exc), "elapsed_ms": elapsed_ms},
                    level="WARN",
                )
                return soap_fault_xml(
                    "soapenv:Client.SchemaValidationError",
                    "XSD schema validation failed for SOAP payload.",
                    400,
                )
            except etree.XMLSyntaxError as exc:
                elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
                write_security_log(
                    src_ip,
                    "POST",
                    "/soap/invoice",
                    400,
                    "XML_SYNTAX_ERROR",
                    {"error": str(exc), "elapsed_ms": elapsed_ms},
                    level="WARN",
                )
                return soap_fault_xml(
                    "soapenv:Client.MalformedXML",
                    "Malformed XML request payload.",
                    400,
                )
        else:
            # VULNERABLE MODE:
            # - For internal DTD entity expansion (Billion Laughs), Python's stdlib Expat/minidom
            #   demonstrates classic unmitigated CVE-2013-1664 exponential memory/CPU amplification.
            # - For external entity (XXE SYSTEM/PUBLIC), lxml resolves entities via SandboxLabResolver.
            try:
                if has_entity and not has_system_or_public:
                    dom = minidom.parseString(raw_text)
                    xml_normalized = dom.toxml(encoding="utf-8")
                    safe_no_dtd = etree.XMLParser(resolve_entities=False, load_dtd=False, huge_tree=True)
                    doc = etree.fromstring(xml_normalized, parser=safe_no_dtd)
                else:
                    vuln_parser = etree.XMLParser(
                        resolve_entities=True,
                        load_dtd=True,
                        no_network=False,
                        huge_tree=True,
                        dtd_validation=False,
                    )
                    vuln_parser.resolvers.add(SandboxLabResolver())
                    doc = etree.fromstring(raw_bytes, parser=vuln_parser)
            except Exception as exc:
                elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)
                write_security_log(
                    src_ip,
                    "POST",
                    "/soap/invoice",
                    500,
                    "XML_PARSER_ERROR",
                    {
                        "error": str(exc),
                        "elapsed_ms": elapsed_ms,
                    },
                    level="ERROR",
                )
                return soap_fault_xml("soapenv:Server", str(exc), 500)

    peak_mem_kb = mem_stats["peak_kb"]
    elapsed_ms = round((time.perf_counter() - start_time) * 1000, 2)

    body_nodes = doc.xpath("//*[local-name()='Body']")
    body = body_nodes[0] if body_nodes else doc

    # Determine operation
    if body.xpath(".//*[local-name()='GetInvoiceRequest']"):
        partner_code = extract_text(body, "partnerCode", "UNKNOWN")
        invoice_id = extract_text(body, "invoiceId", "")
        expanded_len = len(invoice_id)

        # Detect whether XXE or XML Bomb occurred in vulnerable mode for telemetry
        if mode == "vulnerable" and (has_entity or expanded_len > 1000):
            if has_system_or_public:
                write_security_log(
                    src_ip,
                    "POST",
                    "/soap/invoice",
                    200,
                    "XXE_EXPLOIT_SUCCEEDED",
                    {
                        "partnerCode": partner_code,
                        "leaked_length": expanded_len,
                        "elapsed_ms": elapsed_ms,
                    },
                    level="CRITICAL",
                )
            else:
                write_security_log(
                    src_ip,
                    "POST",
                    "/soap/invoice",
                    200,
                    "XML_BOMB_EXPANSION_OBSERVED",
                    {
                        "payload_bytes": len(raw_bytes),
                        "expanded_bytes": expanded_len,
                        "peak_memory_kb": peak_mem_kb,
                        "elapsed_ms": elapsed_ms,
                    },
                    level="CRITICAL",
                )

        inv = MOCK_INVOICES.get(invoice_id)
        if inv:
            if mode == "patched" and inv["partnerCode"] != partner_code:
                write_security_log(
                    src_ip,
                    "POST",
                    "/soap/invoice",
                    403,
                    "SOAP_PARTNER_ACCESS_DENIED",
                    {
                        "requested_invoice": invoice_id,
                        "requester_partner": partner_code,
                        "owner_partner": inv["partnerCode"],
                        "elapsed_ms": elapsed_ms,
                    },
                    level="HIGH",
                    user_id=partner_code,
                )
                return soap_fault_xml(
                    "soapenv:Client.AccessDenied",
                    "Forbidden: Partner is not authorized to view this invoice.",
                    403,
                )

            inner = (
                "<pay:GetInvoiceResponse>"
                f"<pay:invoiceId>{escape(invoice_id)}</pay:invoiceId>"
                f"<pay:partnerCode>{escape(inv['partnerCode'])}</pay:partnerCode>"
                f"<pay:amount>{inv['amount']}</pay:amount>"
                f"<pay:currency>{inv['currency']}</pay:currency>"
                f"<pay:status>{inv['status']}</pay:status>"
                f"<pay:settledAt>{inv['settledAt']}</pay:settledAt>"
                "</pay:GetInvoiceResponse>"
            )
            write_security_log(
                src_ip,
                "POST",
                "/soap/invoice",
                200,
                "SOAP_INVOICE_LOOKUP",
                {"invoiceId": invoice_id, "found": True, "elapsed_ms": elapsed_ms},
                user_id=partner_code,
            )
            return soap_response_xml(inner)

        # Classic In-band XXE reflection in error/lookup response when vulnerable
        safe_preview = (
            invoice_id
            if expanded_len <= 4096
            else (
                f"{invoice_id[:256]}... [TRUNCATED expanded_length={expanded_len} chars, "
                f"peak_mem_kb={peak_mem_kb}, elapsed_ms={elapsed_ms}]"
            )
        )
        inner = (
            "<pay:GetInvoiceResponse>"
            f"<pay:invoiceId>{escape(safe_preview)}</pay:invoiceId>"
            "<pay:status>NOT_FOUND</pay:status>"
            f"<pay:message>Invoice '{escape(safe_preview)}' was not found for partner {escape(partner_code)}</pay:message>"
            "</pay:GetInvoiceResponse>"
        )
        if mode == "vulnerable" and not has_entity:
            write_security_log(
                src_ip,
                "POST",
                "/soap/invoice",
                200,
                "SOAP_INVOICE_LOOKUP",
                {"invoiceId": invoice_id[:128], "found": False, "elapsed_ms": elapsed_ms},
            )
        elif mode == "patched":
            write_security_log(
                src_ip,
                "POST",
                "/soap/invoice",
                200,
                "SOAP_INVOICE_LOOKUP",
                {"invoiceId": invoice_id, "found": False, "elapsed_ms": elapsed_ms},
                user_id=partner_code,
            )
        return soap_response_xml(inner)

    if body.xpath(".//*[local-name()='VerifyTransactionRequest']"):
        tx_ref = extract_text(body, "transactionRef", "")
        tx = MOCK_TRANSACTIONS.get(tx_ref, {"status": "NOT_FOUND", "ledgerAmount": "0.00"})
        write_security_log(
            src_ip,
            "POST",
            "/soap/invoice",
            200,
            "SOAP_VERIFY_TRANSACTION",
            {"transactionRef": tx_ref[:64], "result": tx["status"], "elapsed_ms": elapsed_ms},
        )
        inner = (
            "<pay:VerifyTransactionResponse>"
            f"<pay:transactionRef>{escape(tx_ref[:64])}</pay:transactionRef>"
            f"<pay:verificationStatus>{tx['status']}</pay:verificationStatus>"
            f"<pay:ledgerAmount>{tx['ledgerAmount']}</pay:ledgerAmount>"
            "</pay:VerifyTransactionResponse>"
        )
        return soap_response_xml(inner)

    if body.xpath(".//*[local-name()='ImportReportRequest']"):
        batch_id = extract_text(body, "batchId", "BATCH-000")
        rec_count = extract_text(body, "recordCount", "0")
        write_security_log(
            src_ip,
            "POST",
            "/soap/invoice",
            200,
            "SOAP_IMPORT_REPORT",
            {"batchId": batch_id[:64], "recordCount": rec_count, "elapsed_ms": elapsed_ms},
        )
        inner = (
            "<pay:ImportReportResponse>"
            f"<pay:batchId>{escape(batch_id[:64])}</pay:batchId>"
            "<pay:accepted>true</pay:accepted>"
            f"<pay:processedRecords>{escape(rec_count)}</pay:processedRecords>"
            "</pay:ImportReportResponse>"
        )
        return soap_response_xml(inner)

    return soap_fault_xml("soapenv:Client.UnknownOperation", "Unsupported SOAP operation.", 400)


if __name__ == "__main__":
    host = os.environ.get("BIND_HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "3001"))
    print(f"[soap-xml-service] Starting on http://{host}:{port} (SECURITY_MODE={get_security_mode()})")
    app.run(host=host, port=port, threaded=True)
