# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }

from genlayer import *
import hashlib
import json
import re
import typing

GOOGLE_DOH_BASE = "https://dns.google/resolve"
CERTSPOTTER_BASE = "https://api.certspotter.com/v1/issuances"
CAA_DNS_TYPE = 257

# Deterministic mapping from X.509 issuer substrings to RFC 8659 CAA property domains
ISSUER_TO_CAA_DOMAINS = (
    ("let's encrypt", ("letsencrypt.org",)),
    ("google trust services", ("pki.goog", "google.com")),
    ("digicert", ("digicert.com", "amazon.com")),
    ("sectigo", ("sectigo.com", "comodoca.com")),
    ("comodo", ("sectigo.com", "comodoca.com")),
    ("globalsign", ("globalsign.com",)),
    ("amazon", ("amazon.com", "amazontrust.com", "awstrust.com")),
    ("entrust", ("entrust.net",)),
    ("godaddy", ("godaddy.com",)),
    ("ssl.com", ("ssl.com",)),
    ("zerossl", ("sectigo.com", "zerossl.com")),
    ("buypass", ("buypass.com",)),
    ("identrust", ("identrust.com",)),
    ("actalis", ("actalis.it",)),
    ("harica", ("harica.gr",)),
)


def canonical_json(data: typing.Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_domain(domain: str) -> str:
    cleaned = domain.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 253:
        raise ValueError("domain must be 1-253 characters")
    if not re.match(r"^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", cleaned):
        raise ValueError(f"Invalid domain: {domain}")
    return cleaned


def normalize_cert_sha256(h: str) -> str:
    cleaned = h.strip().lower().removeprefix("0x")
    if not re.match(r"^[0-9a-f]{64}$", cleaned):
        raise ValueError("cert_sha256 must be a 64-character lowercase hex SHA-256 fingerprint")
    return cleaned


def parse_caa_records(raw_json: str) -> dict:
    """
    Parse RFC 8659 CAA records from Google DoH JSON into structured issue / issuewild allowlists.
    Returns ok=False on nonzero DNS Status (e.g. Status=2 SERVFAIL) or malformed/unexpected payloads
    so callers safely produce POLICY_UNAVAILABLE instead of treating lookup failure as compliance.
    """
    try:
        payload = json.loads(raw_json)
    except Exception:
        return {
            "ok": False,
            "error": "doh_malformed_json",
            "dns_status": -1,
            "has_caa": False,
            "has_issue_tag": False,
            "has_issuewild_tag": False,
            "issue": [],
            "issuewild": [],
            "raw_count": 0,
        }

    if not isinstance(payload, dict):
        return {
            "ok": False,
            "error": "doh_unexpected_payload_type",
            "dns_status": -1,
            "has_caa": False,
            "has_issue_tag": False,
            "has_issuewild_tag": False,
            "issue": [],
            "issuewild": [],
            "raw_count": 0,
        }

    raw_status = payload.get("Status")
    if isinstance(raw_status, bool) or not isinstance(raw_status, int):
        return {
            "ok": False,
            "error": "doh_missing_or_invalid_status",
            "dns_status": -1,
            "has_caa": False,
            "has_issue_tag": False,
            "has_issuewild_tag": False,
            "issue": [],
            "issuewild": [],
            "raw_count": 0,
        }

    if raw_status != 0:
        return {
            "ok": False,
            "error": f"doh_dns_status_{raw_status}",
            "dns_status": raw_status,
            "has_caa": False,
            "has_issue_tag": False,
            "has_issuewild_tag": False,
            "issue": [],
            "issuewild": [],
            "raw_count": 0,
        }

    raw_answers = payload.get("Answer", [])
    if raw_answers is None:
        raw_answers = []
    if not isinstance(raw_answers, list):
        return {
            "ok": False,
            "error": "doh_invalid_answer_field",
            "dns_status": 0,
            "has_caa": False,
            "has_issue_tag": False,
            "has_issuewild_tag": False,
            "issue": [],
            "issuewild": [],
            "raw_count": 0,
        }

    issue_set = set()
    issuewild_set = set()
    has_issue_tag = False
    has_issuewild_tag = False
    raw_count = 0

    for ans in raw_answers:
        if not isinstance(ans, dict):
            return {
                "ok": False,
                "error": "doh_invalid_answer_entry",
                "dns_status": 0,
                "has_caa": False,
                "has_issue_tag": False,
                "has_issuewild_tag": False,
                "issue": [],
                "issuewild": [],
                "raw_count": 0,
            }
        rec_type = ans.get("type", -1)
        if isinstance(rec_type, bool) or not isinstance(rec_type, int) or rec_type != CAA_DNS_TYPE:
            continue
        raw_data = str(ans.get("data", "")).strip()
        # Typical Google DoH format: '0 issue "pki.goog"' or '0 issue "digicert.com; cansignhttpexchanges=yes"'
        m = re.match(r"^\d+\s+(issue|issuewild|iodef)\s+\"?([^\"]*)\"?$", raw_data, flags=re.IGNORECASE)
        if not m:
            continue
        raw_count += 1
        tag = m.group(1).lower()
        val_full = m.group(2).strip().lower()
        ca_domain = val_full.split(";")[0].strip()
        if tag == "issue":
            has_issue_tag = True
            if ca_domain and ca_domain != ";":
                issue_set.add(ca_domain)
        elif tag == "issuewild":
            has_issuewild_tag = True
            if ca_domain and ca_domain != ";":
                issuewild_set.add(ca_domain)

    return {
        "ok": True,
        "error": "",
        "dns_status": 0,
        "has_caa": has_issue_tag or has_issuewild_tag,
        "has_issue_tag": has_issue_tag,
        "has_issuewild_tag": has_issuewild_tag,
        "issue": sorted(issue_set),
        "issuewild": sorted(issuewild_set),
        "raw_count": raw_count,
    }


def resolve_issuer_caa_domains(issuer_name: str) -> list:
    low = (issuer_name or "").lower()
    matched = []
    for needle, domains in ISSUER_TO_CAA_DOMAINS:
        if needle in low:
            for d in domains:
                if d not in matched:
                    matched.append(d)
    return matched


def evaluate_ct_against_caa(domain: str, cert_sha256: str, caa_policy: dict, ct_json: str) -> dict:
    """
    Find exact cert_sha256 in CertSpotter CT log issuances and check compliance against DNS CAA policy.
    Safely produces POLICY_UNAVAILABLE on unavailable DNS status or malformed/unexpected CT payloads.
    Follows RFC 8659 tag applicability: issuewild-only records do NOT restrict non-wildcard certificates.
    """
    if not caa_policy.get("ok", False):
        return {
            "status": "POLICY_UNAVAILABLE",
            "reason": str(caa_policy.get("error", "caa_policy_unavailable")),
            "issuer_name": "",
            "issuer_caa_domains": [],
            "is_wildcard": False,
            "not_before": "",
            "not_after": "",
        }

    try:
        entries = json.loads(ct_json)
    except Exception:
        return {
            "status": "POLICY_UNAVAILABLE",
            "reason": "certspotter_malformed_json",
            "issuer_name": "",
            "issuer_caa_domains": [],
            "is_wildcard": False,
            "not_before": "",
            "not_after": "",
        }

    if not isinstance(entries, list):
        return {
            "status": "POLICY_UNAVAILABLE",
            "reason": "certspotter_unexpected_payload_type",
            "issuer_name": "",
            "issuer_caa_domains": [],
            "is_wildcard": False,
            "not_before": "",
            "not_after": "",
        }

    matched_cert = None
    for item in entries:
        if not isinstance(item, dict):
            return {
                "status": "POLICY_UNAVAILABLE",
                "reason": "certspotter_invalid_entry_type",
                "issuer_name": "",
                "issuer_caa_domains": [],
                "is_wildcard": False,
                "not_before": "",
                "not_after": "",
            }
        c_hash = str(item.get("cert_sha256", "")).strip().lower()
        if c_hash == cert_sha256:
            matched_cert = item
            break

    if matched_cert is None:
        return {
            "status": "CERT_NOT_FOUND",
            "reason": "cert_sha256_not_found_in_ct_log",
            "issuer_name": "",
            "issuer_caa_domains": [],
            "is_wildcard": False,
            "not_before": "",
            "not_after": "",
        }

    raw_dns_names = matched_cert.get("dns_names")
    raw_issuer = matched_cert.get("issuer")
    if not isinstance(raw_dns_names, list) or not isinstance(raw_issuer, dict):
        return {
            "status": "POLICY_UNAVAILABLE",
            "reason": "certspotter_unexpected_entry_schema",
            "issuer_name": "",
            "issuer_caa_domains": [],
            "is_wildcard": False,
            "not_before": "",
            "not_after": "",
        }

    is_wildcard = any(str(n).strip().lower() == f"*.{domain}" for n in raw_dns_names)
    issuer_name = str(raw_issuer.get("name", "")).strip()[:200]
    issuer_domains = resolve_issuer_caa_domains(issuer_name)

    # RFC 8659 Section 4 tag applicability:
    # - Wildcard certificates: issuewild takes precedence when present; otherwise issue applies.
    # - Non-wildcard certificates: ONLY issue applies; issuewild-only records impose no restriction.
    if is_wildcard:
        if caa_policy.get("has_issuewild_tag"):
            applicable = True
            allowed = caa_policy.get("issuewild", [])
        elif caa_policy.get("has_issue_tag"):
            applicable = True
            allowed = caa_policy.get("issue", [])
        else:
            applicable = False
            allowed = []
    else:
        if caa_policy.get("has_issue_tag"):
            applicable = True
            allowed = caa_policy.get("issue", [])
        else:
            applicable = False
            allowed = []

    if not applicable:
        status = "CAA_COMPLIANT"
        reason = (
            "no_applicable_issue_restriction_for_nonwildcard"
            if (not is_wildcard and caa_policy.get("has_issuewild_tag"))
            else "domain_publishes_no_restricting_caa"
        )
    elif any(d in allowed for d in issuer_domains):
        status = "CAA_COMPLIANT"
        reason = "issuer_authorized_by_caa"
    elif not issuer_domains:
        status = "UNMAPPED_ISSUER"
        reason = "issuer_not_in_deterministic_caa_map"
    else:
        status = "CAA_VIOLATION"
        reason = f"issuer_{issuer_domains[0]}_not_in_caa_{','.join(allowed) or 'DENY_ALL'}"

    return {
        "status": status,
        "reason": reason,
        "issuer_name": issuer_name,
        "issuer_caa_domains": issuer_domains,
        "is_wildcard": is_wildcard,
        "not_before": str(matched_cert.get("not_before", "")).strip()[:40],
        "not_after": str(matched_cert.get("not_after", "")).strip()[:40],
    }


class CTPolicyOracle(gl.Contract):
    """
    TLS Certificate Transparency (CertSpotter) x DNS CAA Policy Verifier Primitive.

    - Independent validators fetch live DNS CAA records (Google DoH type=257) AND Certificate
      Transparency issuance logs (CertSpotter API) under gl.eq_principle.strict_eq.
    - Pure deterministic RFC 8659 policy evaluation flags unauthorized CA issuance (CAA_VIOLATION),
      respects issue vs issuewild scope rules, handles nonzero DNS Status / malformed HTTP-200
      payloads safely as POLICY_UNAVAILABLE (no-fault), and rejects non-existent fingerprints.
    - Consumed synchronously by CertBountyVault via gl.get_contract_at().view().get_audit_json().
    """

    owner: Address
    audit_counter: u256
    audits: TreeMap[str, str]
    audit_ids: DynArray[str]

    def __init__(self):
        self.owner = gl.message.sender_address
        self.audit_counter = u256(0)

    @gl.public.write
    def register_audit(self, domain: str, cert_sha256: str) -> str:
        clean_domain = normalize_domain(domain)
        clean_hash = normalize_cert_sha256(cert_sha256)

        self.audit_counter = u256(int(self.audit_counter) + 1)
        aid = f"CAA-{int(self.audit_counter):04d}"

        rec = {
            "audit_id": aid,
            "creator": str(gl.message.sender_address),
            "domain": clean_domain,
            "cert_sha256": clean_hash,
            "status": "PENDING",
            "reason": "",
            "caa_policy": {},
            "audit_digest": "",
        }
        self.audits[aid] = canonical_json(rec)
        self.audit_ids.append(aid)
        return aid

    @gl.public.write
    def verify_caa_compliance(self, audit_id: str) -> str:
        """Fetch live DNS CAA and CertSpotter CT issuances under strict_eq and seal audit verdict."""
        raw = self.audits.get(audit_id, "")
        if not raw:
            raise ValueError(f"Audit not found: {audit_id}")
        rec = json.loads(raw)
        if rec["status"] != "PENDING":
            raise ValueError(f"Audit {audit_id} already sealed ({rec['status']})")

        domain = rec["domain"]
        cert_sha256 = rec["cert_sha256"]
        caa_url = f"{GOOGLE_DOH_BASE}?name={domain}&type=CAA"
        ct_url = f"{CERTSPOTTER_BASE}?domain={domain}&include_subdomains=false&expand=dns_names&expand=issuer"

        def fetch_and_check() -> str:
            try:
                caa_resp = gl.nondet.web.get(caa_url)
                caa_st = getattr(caa_resp, "status", getattr(caa_resp, "status_code", 0))
                if caa_st != 200:
                    return canonical_json({"status": "POLICY_UNAVAILABLE", "reason": f"doh_caa_http_{caa_st}", "caa_policy": {}})
                caa_body = caa_resp.body.decode("utf-8", errors="replace") if isinstance(caa_resp.body, (bytes, bytearray)) else str(caa_resp.body)

                caa_policy = parse_caa_records(caa_body)
                if not caa_policy.get("ok", False):
                    return canonical_json({
                        "status": "POLICY_UNAVAILABLE",
                        "reason": str(caa_policy.get("error", "doh_caa_unavailable")),
                        "caa_policy": caa_policy,
                    })

                ct_resp = gl.nondet.web.get(ct_url)
                ct_st = getattr(ct_resp, "status", getattr(ct_resp, "status_code", 0))
                if ct_st != 200:
                    return canonical_json({"status": "POLICY_UNAVAILABLE", "reason": f"certspotter_http_{ct_st}", "caa_policy": caa_policy})
                ct_body = ct_resp.body.decode("utf-8", errors="replace") if isinstance(ct_resp.body, (bytes, bytearray)) else str(ct_resp.body)

                res = evaluate_ct_against_caa(domain, cert_sha256, caa_policy, ct_body)
                res["caa_policy"] = caa_policy
                return canonical_json(res)
            except Exception as exc:
                return canonical_json({
                    "status": "POLICY_UNAVAILABLE",
                    "reason": f"oracle_parse_error:{type(exc).__name__}",
                    "caa_policy": {},
                })

        agreed = json.loads(gl.eq_principle.strict_eq(fetch_and_check))
        rec.update(agreed)
        rec["verified_by"] = str(gl.message.sender_address)
        rec["audit_digest"] = sha256_hex(canonical_json(rec))
        self.audits[audit_id] = canonical_json(rec)
        return rec["status"]

    @gl.public.view
    def get_audit_json(self, audit_id: str) -> str:
        return self.audits.get(audit_id, "")

    @gl.public.view
    def get_audit(self, audit_id: str) -> typing.Any:
        raw = self.audits.get(audit_id, "")
        return json.loads(raw) if raw else {}

    @gl.public.view
    def list_audits(self) -> typing.Any:
        out = []
        for aid in self.audit_ids:
            raw = self.audits.get(aid, "")
            if raw:
                out.append(json.loads(raw))
        return out
