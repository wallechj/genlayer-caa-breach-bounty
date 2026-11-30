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
    """Parse RFC 8659 CAA records from Google DoH JSON into structured issue / issuewild allowlists."""
    payload = json.loads(raw_json)
    if not isinstance(payload, dict):
        raise ValueError("DoH CAA payload must be JSON object")
    if int(payload.get("Status", -1)) != 0:
        return {"has_caa": False, "issue": [], "issuewild": [], "raw_count": 0}

    answers = payload.get("Answer") if isinstance(payload.get("Answer"), list) else []
    issue_set = set()
    issuewild_set = set()
    has_issue_tag = False
    has_issuewild_tag = False
    raw_count = 0

    for ans in answers:
        if not isinstance(ans, dict) or int(ans.get("type", -1)) != CAA_DNS_TYPE:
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
    """
    entries = json.loads(ct_json)
    if not isinstance(entries, list):
        raise ValueError("CertSpotter response must be a JSON array")

    matched_cert = None
    for item in entries:
        if not isinstance(item, dict):
            continue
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

    dns_names = matched_cert.get("dns_names") if isinstance(matched_cert.get("dns_names"), list) else []
    is_wildcard = any(str(n).strip().lower() == f"*.{domain}" for n in dns_names)
    issuer_obj = matched_cert.get("issuer") if isinstance(matched_cert.get("issuer"), dict) else {}
    issuer_name = str(issuer_obj.get("name", "")).strip()[:200]
    issuer_domains = resolve_issuer_caa_domains(issuer_name)

    if not caa_policy.get("has_caa"):
        status = "CAA_COMPLIANT"
        reason = "domain_publishes_no_restricting_caa"
    else:
        if is_wildcard and caa_policy.get("has_issuewild_tag"):
            allowed = caa_policy.get("issuewild", [])
        else:
            allowed = caa_policy.get("issue", [])

        if any(d in allowed for d in issuer_domains):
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
    - Pure deterministic RFC 8659 policy evaluation flags unauthorized CA issuance (CAA_VIOLATION)
      while rejecting non-existent fingerprints (CERT_NOT_FOUND) and unmapped CAs safely.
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
            caa_resp = gl.nondet.web.get(caa_url)
            caa_st = getattr(caa_resp, "status", getattr(caa_resp, "status_code", 0))
            if caa_st != 200:
                return canonical_json({"status": "POLICY_UNAVAILABLE", "reason": f"doh_caa_http_{caa_st}", "caa_policy": {}})
            caa_body = caa_resp.body.decode("utf-8", errors="replace") if isinstance(caa_resp.body, (bytes, bytearray)) else str(caa_resp.body)

            ct_resp = gl.nondet.web.get(ct_url)
            ct_st = getattr(ct_resp, "status", getattr(ct_resp, "status_code", 0))
            if ct_st != 200:
                return canonical_json({"status": "POLICY_UNAVAILABLE", "reason": f"certspotter_http_{ct_st}", "caa_policy": {}})
            ct_body = ct_resp.body.decode("utf-8", errors="replace") if isinstance(ct_resp.body, (bytes, bytearray)) else str(ct_resp.body)

            caa_policy = parse_caa_records(caa_body)
            res = evaluate_ct_against_caa(domain, cert_sha256, caa_policy, ct_body)
            res["caa_policy"] = caa_policy
            return canonical_json(res)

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
