# { "Depends": "py-genlayer:1jb45aa8ynh2a9c9xn3b7qqh8sm5q93hwfp7jqmwsfhh8jpz09h6" }

from genlayer import *
from datetime import datetime, timezone
import hashlib
import json
import typing

# Bounded timeout after which an OPEN report stuck on a PENDING oracle audit can be safely refunded
PENDING_REFUND_DELAY_SECONDS = 86_400  # 24 hours


@gl.evm.contract_interface
class _Wallet:
    class View:
        pass

    class Write:
        pass


def canonical_json(data: typing.Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def parse_chain_datetime_epoch(raw_dt: str) -> int:
    s = str(raw_dt or "").strip()
    if not s:
        raise ValueError("Missing trusted chain timestamp in gl.message_raw['datetime']")
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return int(dt.timestamp())


class CertBountyVault(gl.Contract):
    """
    Native-GEN Security Bounty Vault for TLS Certificate Transparency / CAA Breach Reports.

    - Domain owner funds a native GEN bounty program for a domain with a minimum anti-spam bond.
    - Security researchers submit a PENDING audit_id on CTPolicyOracle with a GEN reporter bond
      (duplicate cert_sha256 fingerprints on the same program are rejected while active/settled).
    - settle_report() reads CTPolicyOracle synchronously:
        * CAA_VIOLATION -> pays bounty + returns bond to researcher; marks program PAID_OUT so
          no second outstanding report can double-drain the bounty (other open reports unwind safely).
        * CAA_COMPLIANT / CERT_NOT_FOUND -> slashes reporter bond to domain owner; bounty stays ACTIVE.
        * POLICY_UNAVAILABLE / UNMAPPED_ISSUER -> no-fault unwind returning bond to researcher and
          clearing the fingerprint lock so a transient outage does not permanently block reporting.
    - refund_expired_pending_report() provides a bounded chain-time escape hatch (24h) so a report
      whose oracle audit never leaves PENDING cannot lock the reporter bond permanently.
    - Pull-payment withdrawals via _Wallet.emit_transfer with exact wei conservation accounting.
    """

    owner: Address
    oracle: Address
    program_counter: u256
    report_counter: u256
    total_deposited_wei: u256
    total_withdrawn_wei: u256
    total_locked_wei: u256
    total_withdrawable_wei: u256
    programs: TreeMap[str, str]
    reports: TreeMap[str, str]
    reported_fingerprints: TreeMap[str, str]
    program_ids: DynArray[str]
    report_ids: DynArray[str]
    withdrawable: TreeMap[Address, u256]

    def __init__(self, oracle_address: str):
        self.owner = gl.message.sender_address
        self.oracle = Address(oracle_address)
        self.program_counter = u256(0)
        self.report_counter = u256(0)
        self.total_deposited_wei = u256(0)
        self.total_withdrawn_wei = u256(0)
        self.total_locked_wei = u256(0)
        self.total_withdrawable_wei = u256(0)

    def _read_audit(self, audit_id: str) -> dict:
        raw = gl.get_contract_at(self.oracle).view().get_audit_json(audit_id)
        if not raw:
            raise ValueError(f"CTPolicyOracle audit not found: {audit_id}")
        return json.loads(raw)

    def _chain_epoch(self) -> int:
        return parse_chain_datetime_epoch(gl.message_raw["datetime"])

    def _credit(self, recipient: Address, amount_wei: int) -> None:
        if amount_wei <= 0:
            return
        prev = int(self.withdrawable.get(recipient, u256(0)))
        self.withdrawable[recipient] = u256(prev + amount_wei)
        self.total_withdrawable_wei = u256(int(self.total_withdrawable_wei) + amount_wei)

    @gl.public.write.payable
    def create_program(self, domain: str, min_reporter_bond_wei: int) -> str:
        clean_domain = domain.strip().lower().rstrip(".")
        if not clean_domain or "." not in clean_domain or len(clean_domain) > 253:
            raise ValueError("Invalid domain")
        bounty_wei = int(gl.message.value)
        if bounty_wei <= 0:
            raise ValueError("Must attach strictly positive GEN bounty pool")
        if min_reporter_bond_wei <= 0:
            raise ValueError("min_reporter_bond_wei must be strictly positive")

        self.program_counter = u256(int(self.program_counter) + 1)
        pid = f"BPG-{int(self.program_counter):04d}"

        prog = {
            "program_id": pid,
            "domain": clean_domain,
            "sponsor": str(gl.message.sender_address),
            "bounty_wei": bounty_wei,
            "min_reporter_bond_wei": int(min_reporter_bond_wei),
            "status": "ACTIVE",
            "winning_report_id": "",
        }
        self.programs[pid] = canonical_json(prog)
        self.program_ids.append(pid)

        self.total_deposited_wei = u256(int(self.total_deposited_wei) + bounty_wei)
        self.total_locked_wei = u256(int(self.total_locked_wei) + bounty_wei)
        return pid

    @gl.public.write.payable
    def submit_breach_report(self, program_id: str, audit_id: str) -> str:
        raw_p = self.programs.get(program_id, "")
        if not raw_p:
            raise ValueError(f"Program not found: {program_id}")
        prog = json.loads(raw_p)
        if prog["status"] != "ACTIVE":
            raise ValueError(f"Program {program_id} is not ACTIVE ({prog['status']})")

        reporter = str(gl.message.sender_address)
        if reporter.lower() == prog["sponsor"].lower():
            raise ValueError("Program sponsor cannot submit breach report against own program")

        bond_wei = int(gl.message.value)
        if bond_wei < int(prog["min_reporter_bond_wei"]):
            raise ValueError(f"Reporter bond {bond_wei} wei below minimum {prog['min_reporter_bond_wei']}")

        audit = self._read_audit(audit_id)
        if audit.get("status") != "PENDING":
            raise ValueError(f"Audit {audit_id} must be PENDING when submitting report")
        if audit.get("domain") != prog["domain"]:
            raise ValueError(f"Domain mismatch: audit={audit.get('domain')} vs program={prog['domain']}")

        fp_key = f"{program_id}:{audit['cert_sha256']}"
        if self.reported_fingerprints.get(fp_key, ""):
            raise ValueError("This cert_sha256 was already reported on this program")

        now_epoch = self._chain_epoch()
        self.report_counter = u256(int(self.report_counter) + 1)
        rid = f"RPT-{int(self.report_counter):04d}"

        report = {
            "report_id": rid,
            "program_id": program_id,
            "audit_id": audit_id,
            "domain": prog["domain"],
            "cert_sha256": audit["cert_sha256"],
            "reporter": reporter,
            "bond_wei": bond_wei,
            "created_at_epoch": now_epoch,
            "refund_available_after_epoch": now_epoch + PENDING_REFUND_DELAY_SECONDS,
            "status": "OPEN",
            "reporter_payout_wei": 0,
            "sponsor_payout_wei": 0,
            "settlement_digest": "",
        }
        self.reports[rid] = canonical_json(report)
        self.report_ids.append(rid)
        self.reported_fingerprints[fp_key] = rid

        self.total_deposited_wei = u256(int(self.total_deposited_wei) + bond_wei)
        self.total_locked_wei = u256(int(self.total_locked_wei) + bond_wei)
        return rid

    @gl.public.write
    def settle_report(self, report_id: str) -> str:
        raw_r = self.reports.get(report_id, "")
        if not raw_r:
            raise ValueError(f"Report not found: {report_id}")
        report = json.loads(raw_r)
        if report["status"] != "OPEN":
            raise ValueError(f"Report {report_id} already settled ({report['status']})")

        prog = json.loads(self.programs[report["program_id"]])
        bond = int(report["bond_wei"])

        # If program already paid out to an earlier winning report, refund this report's bond cleanly
        if prog["status"] == "PAID_OUT":
            report["status"] = "SUPERSEDED_REFUNDED"
            report["reporter_payout_wei"] = bond
            report["settlement_digest"] = sha256_hex(canonical_json(report))
            self.reports[report_id] = canonical_json(report)
            self.total_locked_wei = u256(int(self.total_locked_wei) - bond)
            self._credit(Address(report["reporter"]), bond)
            return "SUPERSEDED_REFUNDED"

        audit = self._read_audit(report["audit_id"])
        a_status = audit.get("status", "PENDING")
        if a_status == "PENDING":
            raise ValueError(f"CTPolicyOracle audit {report['audit_id']} is still PENDING")

        if a_status == "CAA_VIOLATION":
            bounty = int(prog["bounty_wei"])
            report["status"] = "PAID_OUT"
            report["oracle_status"] = a_status
            report["oracle_digest"] = audit.get("audit_digest", "")
            report["reporter_payout_wei"] = bounty + bond
            report["settlement_digest"] = sha256_hex(canonical_json(report))
            self.reports[report_id] = canonical_json(report)

            prog["status"] = "PAID_OUT"
            prog["winning_report_id"] = report_id
            self.programs[report["program_id"]] = canonical_json(prog)

            self.total_locked_wei = u256(int(self.total_locked_wei) - (bounty + bond))
            self._credit(Address(report["reporter"]), bounty + bond)
            return "PAID_OUT"

        if a_status in ("CAA_COMPLIANT", "CERT_NOT_FOUND"):
            # False alarm -> slash reporter bond to domain owner, program stays ACTIVE
            report["status"] = "REJECTED_SLASHED"
            report["oracle_status"] = a_status
            report["oracle_digest"] = audit.get("audit_digest", "")
            report["sponsor_payout_wei"] = bond
            report["settlement_digest"] = sha256_hex(canonical_json(report))
            self.reports[report_id] = canonical_json(report)

            self.total_locked_wei = u256(int(self.total_locked_wei) - bond)
            self._credit(Address(prog["sponsor"]), bond)
            return "REJECTED_SLASHED"

        # POLICY_UNAVAILABLE / UNMAPPED_ISSUER -> no-fault bond refund and release fingerprint lock
        report["status"] = "VOIDED_NO_FAULT"
        report["oracle_status"] = a_status
        report["oracle_digest"] = audit.get("audit_digest", "")
        report["reporter_payout_wei"] = bond
        report["settlement_digest"] = sha256_hex(canonical_json(report))
        self.reports[report_id] = canonical_json(report)

        fp_key = f"{report['program_id']}:{report['cert_sha256']}"
        self.reported_fingerprints[fp_key] = ""

        self.total_locked_wei = u256(int(self.total_locked_wei) - bond)
        self._credit(Address(report["reporter"]), bond)
        return "VOIDED_NO_FAULT"

    @gl.public.write
    def refund_expired_pending_report(self, report_id: str) -> str:
        """
        Bounded no-fault refund escape hatch if an OPEN report's oracle audit remains PENDING
        past PENDING_REFUND_DELAY_SECONDS (24h) in trusted chain time.
        """
        raw_r = self.reports.get(report_id, "")
        if not raw_r:
            raise ValueError(f"Report not found: {report_id}")
        report = json.loads(raw_r)
        if report["status"] != "OPEN":
            raise ValueError(f"Report {report_id} already settled ({report['status']})")

        prog = json.loads(self.programs[report["program_id"]])
        if prog["status"] == "PAID_OUT":
            raise ValueError("Program already PAID_OUT; call settle_report for immediate refund")

        audit = self._read_audit(report["audit_id"])
        if audit.get("status", "PENDING") != "PENDING":
            raise ValueError(f"Audit {report['audit_id']} is already sealed ({audit.get('status')}); call settle_report")

        now_epoch = self._chain_epoch()
        refund_after = int(report.get("refund_available_after_epoch", 0))
        if now_epoch < refund_after:
            raise ValueError(f"Pending report refund not yet available (chain_epoch={now_epoch}, refund_after={refund_after})")

        bond = int(report["bond_wei"])
        report["status"] = "EXPIRED_NO_FAULT"
        report["oracle_status"] = "PENDING"
        report["reporter_payout_wei"] = bond
        report["settlement_digest"] = sha256_hex(canonical_json(report))
        self.reports[report_id] = canonical_json(report)

        fp_key = f"{report['program_id']}:{report['cert_sha256']}"
        self.reported_fingerprints[fp_key] = ""

        self.total_locked_wei = u256(int(self.total_locked_wei) - bond)
        self._credit(Address(report["reporter"]), bond)
        return "EXPIRED_NO_FAULT"

    @gl.public.write
    def withdraw(self) -> int:
        caller = gl.message.sender_address
        amount_wei = int(self.withdrawable.get(caller, u256(0)))
        if amount_wei <= 0:
            raise ValueError("No withdrawable balance")
        self.withdrawable[caller] = u256(0)
        self.total_withdrawable_wei = u256(int(self.total_withdrawable_wei) - amount_wei)
        self.total_withdrawn_wei = u256(int(self.total_withdrawn_wei) + amount_wei)
        _Wallet(caller).emit_transfer(value=u256(amount_wei))
        return amount_wei

    @gl.public.view
    def get_program(self, program_id: str) -> typing.Any:
        raw = self.programs.get(program_id, "")
        return json.loads(raw) if raw else {}

    @gl.public.view
    def get_report(self, report_id: str) -> typing.Any:
        raw = self.reports.get(report_id, "")
        return json.loads(raw) if raw else {}

    @gl.public.view
    def get_withdrawable(self, account: str) -> int:
        return int(self.withdrawable.get(Address(account), u256(0)))

    @gl.public.view
    def get_accounting_invariant(self) -> typing.Any:
        deposited = int(self.total_deposited_wei)
        withdrawn = int(self.total_withdrawn_wei)
        locked = int(self.total_locked_wei)
        pending = int(self.total_withdrawable_wei)
        return {
            "oracle": str(self.oracle),
            "program_count": int(self.program_counter),
            "report_count": int(self.report_counter),
            "total_deposited_wei": deposited,
            "total_withdrawn_wei": withdrawn,
            "total_locked_wei": locked,
            "total_withdrawable_wei": pending,
            "invariant_balanced": (deposited - withdrawn) == (locked + pending),
        }
