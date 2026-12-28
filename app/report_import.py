"""Safe normalization of user-supplied ZAP report exports."""

import ipaddress
import json
import re
from defusedxml.common import DefusedXmlException
from defusedxml import ElementTree as ET
from urllib.parse import urlsplit, urlunsplit

MAX_REPORT_BYTES = 2_000_000
MAX_FINDINGS = 2_000
MAX_TEXT_LENGTH = 4_000
SEVERITY_POINTS = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Informational": 0}
_SECRET_PATTERNS = (
    re.compile(r"(?i)(authorization\s*:\s*(?:bearer|basic)\s+)[^\s,;]+"),
    re.compile(r"(?i)(cookie\s*:\s*)[^\r\n]+"),
    re.compile(r"(?i)(set-cookie\s*:\s*)[^\r\n]+"),
    re.compile(r"(?i)(\b(?:password|passwd|token|api[_-]?key|secret)\b\s*[=:]\s*)[^\s,;]+"),
)


class ReportImportError(ValueError):
    """Raised for unsupported or unsafe report data."""


def validate_local_target(value: str) -> str:
    """Accept a local lab URL as scope metadata; this function never connects to it."""
    value = value.strip()
    if not value or len(value) > 2_048:
        raise ValueError("Enter a valid local lab URL (maximum 2,048 characters).")
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        raise ValueError("The target URL is malformed.") from exc
    if parsed.scheme.lower() not in ("http", "https") or not hostname:
        raise ValueError("Use an http or https URL with a local hostname.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Credentials, query strings, and fragments are not accepted in target scope.")
    is_loopback = hostname.lower() == "localhost"
    if not is_loopback:
        try:
            is_loopback = ipaddress.ip_address(hostname).is_loopback
        except ValueError:
            is_loopback = False
    if not is_loopback:
        raise ValueError("Only localhost or a loopback IP address is allowed in this lab build.")
    path = parsed.path.rstrip("/")
    netloc = hostname.lower()
    if ":" in hostname:
        netloc = "[{}]".format(netloc)
    if port is not None:
        netloc += ":{}".format(port)
    return urlunsplit((parsed.scheme.lower(), netloc, path, "", ""))


def _redact(text: str) -> str:
    value = str(text or "")[:MAX_TEXT_LENGTH]
    for pattern in _SECRET_PATTERNS:
        value = pattern.sub(r"\1[REDACTED]", value)
    return value


def _clean_url(value: str) -> str:
    try:
        parts = urlsplit(str(value or "")[:MAX_TEXT_LENGTH])
        if not parts.scheme or not parts.netloc:
            return _redact(value)
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            return "[URL omitted]"
        hostname = parts.hostname.lower()
        is_loopback = hostname == "localhost"
        if not is_loopback:
            try:
                is_loopback = ipaddress.ip_address(hostname).is_loopback
            except ValueError:
                is_loopback = False
        if not is_loopback:
            return "[non-local URL omitted]"
        host = parts.hostname or ""
        if ":" in host:
            host = "[{}]".format(host)
        if parts.port:
            host += ":{}".format(parts.port)
        path = _redact(parts.path)
        return urlunsplit((parts.scheme.lower(), host, path, "", ""))[:MAX_TEXT_LENGTH]
    except ValueError:
        return "[URL omitted]"


def _severity(value: str) -> str:
    normalized = str(value or "").strip().lower()
    for label in ("critical", "high", "medium", "low", "informational", "info"):
        if normalized == label or normalized.startswith(label + " "):
            return "Informational" if label == "info" else label.title()
    if normalized in ("4", "3", "2", "1", "0"):
        return {"4": "Critical", "3": "High", "2": "Medium", "1": "Low", "0": "Informational"}[normalized]
    return "Informational"


def _finding(title: str, risk: str, description: str, solution: str, uri: str, parameter: str, evidence: str, cwe: str = "") -> dict:
    severity = _severity(risk)
    return {
        "title": _redact(title) or "Unspecified finding",
        "severity": severity,
        "points": SEVERITY_POINTS[severity],
        "description": _redact(description),
        "solution": _redact(solution),
        "url": _clean_url(uri),
        "parameter": _redact(parameter),
        "evidence": _redact(evidence),
        "cwe": _redact(cwe),
    }


def _from_json(data: dict) -> list:
    if not isinstance(data, dict) or not isinstance(data.get("site", []), list):
        raise ReportImportError("The JSON report does not have the expected ZAP site structure.")
    findings = []
    for site in data.get("site", []):
        if not isinstance(site, dict) or not isinstance(site.get("alerts", []), list):
            raise ReportImportError("The JSON report contains an invalid site or alert list.")
        for alert in site.get("alerts", []):
            if not isinstance(alert, dict):
                raise ReportImportError("The JSON report contains an invalid alert entry.")
            instances = alert.get("instances") or [{}]
            if not isinstance(instances, list) or any(not isinstance(instance, dict) for instance in instances):
                raise ReportImportError("The JSON report contains an invalid alert instance list.")
            for instance in instances[:20]:
                findings.append(_finding(
                    alert.get("alert", "Imported ZAP alert"), alert.get("riskdesc", alert.get("riskcode", "")),
                    alert.get("desc", ""), alert.get("solution", ""), instance.get("uri", ""),
                    instance.get("param", ""), instance.get("evidence", ""), alert.get("cweid", ""),
                ))
                if len(findings) >= MAX_FINDINGS:
                    return findings
    return findings


def _from_xml(content: bytes) -> list:
    try:
        root = ET.fromstring(content)
    except (ET.ParseError, DefusedXmlException) as exc:
        raise ReportImportError("The XML report is not well-formed.") from exc
    findings = []
    alert_items = [node for node in root.iter() if node.tag.rsplit("}", 1)[-1].lower() == "alertitem"]
    for alert in alert_items:
        def text(name: str) -> str:
            node = next((child for child in alert if child.tag.rsplit("}", 1)[-1].lower() == name.lower()), None)
            return node.text or "" if node is not None else ""
        instances = [node for node in alert.iter() if node is not alert and node.tag.rsplit("}", 1)[-1].lower() == "instance"] or [None]
        for instance in instances[:20]:
            def instance_text(name: str) -> str:
                if instance is None:
                    return ""
                node = next((child for child in instance if child.tag.rsplit("}", 1)[-1].lower() == name.lower()), None)
                return node.text or "" if node is not None else ""
            findings.append(_finding(
                text("Alert"), text("RiskDesc") or text("Risk") or text("RiskCode"), text("Desc"), text("Solution"),
                instance_text("URI") or text("URI"), instance_text("Param"),
                instance_text("Evidence"), text("CWEId"),
            ))
            if len(findings) >= MAX_FINDINGS:
                return findings
    return findings


def parse_zap_report(filename: str, content: bytes) -> list:
    """Parse a bounded ZAP JSON/XML report; active test execution is not performed."""
    if len(content) > MAX_REPORT_BYTES:
        raise ReportImportError("Report exceeds the 2 MB import limit.")
    suffix = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if suffix == "json":
        try:
            data = json.loads(content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ReportImportError("The JSON report is invalid.") from exc
        return _from_json(data)
    if suffix == "xml":
        return _from_xml(content)
    raise ReportImportError("Upload a ZAP JSON or XML report.")
