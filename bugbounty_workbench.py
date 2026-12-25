"""Local, read-only bug bounty research helpers."""
from __future__ import annotations
from dataclasses import dataclass, field
from hashlib import sha256
from urllib.parse import urlparse, parse_qsl, unquote, urljoin
import re

@dataclass
class ScopePolicy:
    domains: set[str] = field(default_factory=set)
    urls: set[str] = field(default_factory=set)
    excluded_hosts: set[str] = field(default_factory=set)
    excluded_paths: tuple[str, ...] = ()
    include_subdomains: bool = False

    @classmethod
    def from_values(cls, domains=(), urls=(), excluded_hosts=(), excluded_paths=(), include_subdomains=False):
        from safe_transport import canonical_url
        norm = lambda x: str(x).strip().lower().rstrip(".")
        normalized_urls = set()
        for value in urls:
            if str(value).strip():
                normalized_urls.add(canonical_url(str(value).strip()).rstrip("/"))
        paths = tuple("/" + str(x).strip().lstrip("/").rstrip("/") for x in excluded_paths if str(x).strip())
        return cls({norm(x) for x in domains if str(x).strip()}, normalized_urls,
                   {norm(x) for x in excluded_hosts if str(x).strip()}, paths,
                   bool(include_subdomains))

    def check(self, target: str) -> tuple[bool, str]:
        from safe_transport import canonical_url
        try:
            normalized = canonical_url(target)
            p = urlparse(normalized)
            host = (p.hostname or "").lower().rstrip(".")
            if host in self.excluded_hosts:
                return False, "Host masuk daftar pengecualian."
            path = unquote(p.path or "/")
            if any(path == x or path.startswith(x.rstrip("/") + "/") for x in self.excluded_paths):
                return False, "Path masuk daftar pengecualian."
            if self.urls and normalized.rstrip("/") in self.urls:
                return True, "URL cocok dengan allowlist."
            if host in self.domains:
                return True, "Host cocok dengan allowlist."
            if self.include_subdomains and any(host.endswith("." + d) for d in self.domains):
                return True, "Subdomain cocok dengan kebijakan allowlist."
            return False, "Target tidak cocok dengan allowlist eksplisit."
        except Exception:
            return False, "URL tidak dapat diproses."

def extract_endpoint_inventory(text: str, base_url: str = "") -> dict:
    """Extract URL/path candidates and parameter names from supplied HTML/JS text."""
    text = (text or "")[:2_000_000]
    patterns = [
        r"[\"'`]((?:https?://[^\"'`\s<>]+)?/(?:api/|v[0-9]+/|graphql(?:/[^\"'`]*)?|auth/|oauth/|users?/|accounts?/|files?/)[^\"'`\s<>]*)[\"'`]",
        r"(?:fetch|axios\.(?:get|post|put|patch|delete)|open)\s*\(\s*[\"'`]([^\"'`]+)[\"'`]",
        r"(?:href|src|action)\s*=\s*[\"']([^\"']+)[\"']"
    ]
    raw = set()
    for pat in patterns:
        raw.update(x.strip() for x in re.findall(pat, text, flags=re.I) if x.strip())
    endpoints, params = set(), set()
    for item in raw:
        try:
            full = urljoin(base_url, item) if base_url else item
            p = urlparse(full)
            if p.scheme in ("http", "https") and p.netloc:
                endpoints.add(full)
                params.update(k for k, _ in parse_qsl(p.query, keep_blank_values=True))
            elif item.startswith("/"):
                endpoints.add(item)
                params.update(k for k, _ in parse_qsl(urlparse(item).query, keep_blank_values=True))
        except Exception:
            continue
    params.update(re.findall(r"(?:searchParams\.get|params\.get)\s*\(\s*[\"']([^\"']+)[\"']", text))
    return {"endpoints": sorted(endpoints), "parameters": sorted(params)}

def finding_fingerprint(finding) -> str:
    title = re.sub(r"\s+", " ", str(getattr(finding, "title", "")).strip().lower())
    category = str(getattr(finding, "category", "")).strip().lower()
    detail = re.sub(r"\b\d{2,}\b", "#", str(getattr(finding, "detail", "")).lower())
    return sha256("|".join((category, title, detail[:500])).encode("utf-8", "replace")).hexdigest()[:16]

_SECRET_PATTERNS = [
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(authorization\s*:\s*basic\s+)[A-Za-z0-9+/=]+"), r"\1[REDACTED]"),
    (re.compile(r"(?im)^((?:cookie|set-cookie)\s*:\s*).+$"), r"\1[REDACTED]"),
    (re.compile(r"""(?i)(\b[\w.-]*(?:api[_-]?key|access[_-]?token|refresh[_-]?token|client[_-]?secret|token|secret|password|passwd|session(?:id)?)[\w.-]*[\"']?\s*[=:]\s*[\"']?)[^&\s,\"'}]+"""), r"\1[REDACTED]"),
    (re.compile(r"(?i)([?&](?:token|access_token|api_key|key|secret|password)=)[^&\s]+"), r"\1[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[JWT REDACTED]"),
]
def sanitize_evidence(value: str) -> str:
    result = str(value or "")
    for pattern, replacement in _SECRET_PATTERNS:
        result = pattern.sub(replacement, result)
    return result[:100_000]

def collect_evidence_metadata(report):
    """Create a manifest from evidence already captured; no extra probes are sent."""
    from datetime import datetime, timezone
    records = []
    for index, finding in enumerate(getattr(report, "findings", []) or [], 1):
        raw = str(getattr(finding, "evidence", "") or "")
        safe = sanitize_evidence(raw)
        digest = sha256(safe.encode("utf-8", "replace")).hexdigest() if safe else ""
        records.append({
            "finding_index": index,
            "captured_at_utc": datetime.now(timezone.utc).isoformat(),
            "source": "scanner_observation" if safe else "missing",
            "evidence_present": bool(safe),
            "sha256": digest,
            "bytes": len(safe.encode("utf-8")),
            "redacted_before_export": safe != raw,
            "validation_status": getattr(finding, "validation_status", "Candidate"),
            "confidence": getattr(finding, "confidence", "Low"),
            "note": "Hash membuktikan integritas bukti yang diekspor, bukan validitas kerentanan."
        })
    return records


def report_quality_check(report) -> list[str]:
    """Submission-readiness gate. Never upgrades severity or validation automatically."""
    issues, findings = [], getattr(report, "findings", []) or []
    if not findings:
        return ["Belum ada temuan untuk ditinjau."]
    for i, item in enumerate(findings, 1):
        title = str(getattr(item, "title", "")).strip()
        detail = str(getattr(item, "detail", "")).strip()
        evidence = sanitize_evidence(getattr(item, "evidence", ""))
        remediation = str(getattr(item, "remediation", "")).strip()
        status = str(getattr(item, "validation_status", "Candidate")).lower()
        if not title: issues.append(f"Temuan {i}: judul kosong.")
        if len(detail) < 40: issues.append(f"Temuan {i}: penjelasan teknis terlalu singkat.")
        if not evidence: issues.append(f"Temuan {i}: bukti request/response belum tersedia.")
        if not remediation: issues.append(f"Temuan {i}: rekomendasi remediasi belum ada.")
        if status not in ("validated", "confirmed"):
            issues.append(f"Temuan {i}: status masih {getattr(item, 'validation_status', 'Candidate')}; perlu validasi manual.")
        if not getattr(item, "cwe", None): issues.append(f"Temuan {i}: CWE belum dipetakan.")
        if not getattr(item, "impact", ""): issues.append(f"Temuan {i}: dampak keamanan spesifik belum diisi.")
        if not getattr(item, "actual_result", ""): issues.append(f"Temuan {i}: hasil aktual belum didokumentasikan.")
        if not getattr(item, "expected_result", ""): issues.append(f"Temuan {i}: hasil yang diharapkan belum didokumentasikan.")
        if not getattr(item, "reproduction_steps", None): issues.append(f"Temuan {i}: langkah reproduksi spesifik belum diisi.")
        if str(getattr(item, "scope_status", "Unverified")).lower() not in ("in scope", "verified"):
            issues.append(f"Temuan {i}: scope belum dikonfirmasi.")
        if getattr(item, "severity", "").lower() in ("high", "critical") and status not in ("validated", "confirmed"):
            issues.append(f"Temuan {i}: severity tinggi/kritis tidak boleh disubmit tanpa validasi.")
    return issues


# ---------------------------------------------------------------------------
# Report-engine enhancements: conservative mapping and evidence handling
# ---------------------------------------------------------------------------
from datetime import datetime, timezone
from urllib.parse import urlsplit

_CWE_RULES = [
    (("sql injection", "sqli", "sql-injection"), "CWE-89"),
    (("cross-site scripting", "xss"), "CWE-79"),
    (("cross site request forgery", "csrf"), "CWE-352"),
    (("server-side request forgery", "ssrf"), "CWE-918"),
    (("path traversal", "directory traversal"), "CWE-22"),
    (("command injection", "os command"), "CWE-78"),
    (("insecure direct object", "idor"), "CWE-639"),
    (("broken access control", "authorization bypass"), "CWE-284"),
    (("sensitive information", "information disclosure", "data exposure"), "CWE-200"),
    (("security header", "missing header"), "CWE-693"),
    (("cookie", "httponly", "secure flag", "samesite"), "CWE-1004"),
    (("open redirect",), "CWE-601"),
    (("directory listing",), "CWE-548"),
    (("tls", "ssl", "certificate"), "CWE-295"),
]

def map_cwe(finding) -> list[str]:
    """Suggest CWE IDs from explicit title/category/detail keywords; researcher confirms."""
    existing = list(getattr(finding, "cwe", []) or [])
    if existing:
        return existing
    haystack = " ".join(str(getattr(finding, k, "")) for k in ("title", "category", "detail")).lower()
    return [cwe for terms, cwe in _CWE_RULES if any(term in haystack for term in terms)]

def validation_assessment(finding) -> dict:
    """Heuristic review flags; deliberately never labels a finding False Positive automatically."""
    evidence = sanitize_evidence(getattr(finding, "evidence", ""))
    flags = []
    if not evidence:
        flags.append("No request/response evidence captured")
    if len(str(getattr(finding, "detail", "")).strip()) < 40:
        flags.append("Technical explanation is too short")
    if not getattr(finding, "endpoint", "") and not re.search(r"(?im)^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+", evidence):
        flags.append("Affected endpoint is not explicit")
    if not map_cwe(finding):
        flags.append("CWE mapping needs researcher review")
    evidence_text = str(getattr(finding, "evidence", "") or "")
    # Manual or automatic verification markers count. A failed passive re-observation does not, so it keeps the review flag.
    has_verification_marker = bool(re.search(r"\[(Verifikasi manual|Verifikasi otomatis) ", evidence_text))
    if str(getattr(finding, "validation_status", "")).lower() in ("validated", "confirmed") and not has_verification_marker:
        flags.append("Status tervalidasi tanpa catatan verifikasi manual")
    status = str(getattr(finding, "validation_status", "Candidate"))
    if status.lower() == "false positive":
        outcome = "False Positive"
    elif flags:
        outcome = "Needs Review"
    elif status.lower() in ("validated", "confirmed"):
        outcome = status
    else:
        outcome = "Candidate"
    return {"status": outcome, "flags": flags,
            "false_positive_candidate": bool(flags),
            "note": "Heuristic only. A human must confirm false positives; no finding is discarded automatically."}

def parse_evidence_record(finding, index: int) -> dict:
    raw = str(getattr(finding, "evidence", "") or "")
    safe = sanitize_evidence(raw)
    endpoint = str(getattr(finding, "endpoint", "") or "")
    method = ""
    request_line = re.search(r"(?im)^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP/\d(?:\.\d)?", safe)
    if request_line:
        method = request_line.group(1)
        if not endpoint:
            endpoint = request_line.group(2)
    return {
        "finding_index": index,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "endpoint": endpoint or "Not captured",
        "method": method or "Not captured",
        "request": safe.split("--- Response ---", 1)[0].replace("--- Request ---", "").strip() if safe else "",
        "response": safe.split("--- Response ---", 1)[1].strip() if "--- Response ---" in safe else "",
        "sanitized_evidence": safe,
        "sha256": sha256(safe.encode("utf-8", "replace")).hexdigest() if safe else "",
        "redacted": safe != raw,
    }

def generate_repro_poc(finding) -> str:
    """Generate a non-destructive replay template only for researcher-validated findings."""
    status = str(getattr(finding, "validation_status", "Candidate")).lower()
    if status not in ("validated", "confirmed"):
        return ("# PoC not generated: finding is not marked Validated/Confirmed.\n"
                "# Validate manually in an authorized, in-scope environment first.")
    evidence = sanitize_evidence(getattr(finding, "evidence", ""))
    match = re.search(r"(?im)^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP/\d(?:\.\d)?", evidence)
    if not match:
        return "# PoC not generated: no captured HTTP request line is available."
    method, path = match.group(1), match.group(2)
    host = ""
    hm = re.search(r"(?im)^Host:\s*(\S+)", evidence)
    if hm: host = hm.group(1)
    if not host and path.startswith(("http://", "https://")):
        host = urlsplit(path).netloc
    if not host:
        return "# PoC template requires a researcher-supplied in-scope host."
    url = path if path.startswith(("http://", "https://")) else "https://" + host + (path if path.startswith("/") else "/" + path)
    return ("#!/usr/bin/env bash\nset -euo pipefail\n"
            "# Safe replay template. Use only with explicit authorization and an in-scope test account.\n"
            f"TARGET='{url}'\n"
            f"curl --silent --show-error --include --request '{method}' \"$TARGET\"\n"
            "# Compare the response with the expected secure behavior; do not automate state-changing abuse.\n")

def evidence_manifest_detailed(report) -> list[dict]:
    return [parse_evidence_record(f, i) for i, f in enumerate(getattr(report, "findings", []) or [], 1)]
