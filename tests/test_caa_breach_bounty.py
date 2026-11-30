from contextlib import contextmanager
import importlib.util
import json
import sys
import types
from pathlib import Path


@contextmanager
def raises(expected_exc):
    try:
        yield
    except expected_exc:
        return
    raise AssertionError(f"Expected {expected_exc.__name__} to be raised")


def load_caa_env(caa_resp=(200, '{"Status":0,"Answer":[]}'), ct_resp=(200, "[]")):
    genlayer_mod = types.ModuleType("genlayer")

    class _MockContract:
        pass

    class _MockTreeMap(dict):
        def __class_getitem__(cls, item):
            return cls

    class _MockDynArray(list):
        def __class_getitem__(cls, item):
            return cls

    class _MockAddress(str):
        pass

    class _MockU256(int):
        pass

    class _MockResponse:
        def __init__(self, status, body_str):
            self.status = status
            self.body = body_str.encode("utf-8")

    state = {
        "sender": "0x1111111111111111111111111111111111111111",
        "caa_resp": caa_resp,
        "ct_resp": ct_resp,
        "contracts": {},
        "transfers": [],
    }

    def mock_get(url):
        if "dns.google" in url:
            return _MockResponse(*state["caa_resp"])
        return _MockResponse(*state["ct_resp"])

    class _ContractProxy:
        def __init__(self, addr):
            self.addr = str(addr)

        def view(self):
            return state["contracts"][self.addr]

        def emit_transfer(self, value, on="finalized"):
            state["transfers"].append((self.addr, int(value), on))

    class _PublicNs:
        def __init__(self):
            self.view = lambda fn: fn

        @property
        def write(self):
            def _dec(fn):
                return fn
            _dec.payable = lambda fn: fn
            return _dec

    gl_ns = types.SimpleNamespace()
    gl_ns.Contract = _MockContract
    gl_ns.public = _PublicNs()
    gl_ns.message = types.SimpleNamespace(sender_address=_MockAddress(state["sender"]), value=_MockU256(0))
    gl_ns.nondet = types.SimpleNamespace(web=types.SimpleNamespace(get=mock_get))
    gl_ns.eq_principle = types.SimpleNamespace(strict_eq=lambda fn: fn())
    gl_ns.get_contract_at = lambda addr: _ContractProxy(addr)
    gl_ns.evm = types.SimpleNamespace(contract_interface=lambda cls: (lambda addr: _ContractProxy(addr)))

    genlayer_mod.gl = gl_ns
    genlayer_mod.TreeMap = _MockTreeMap
    genlayer_mod.DynArray = _MockDynArray
    genlayer_mod.Address = _MockAddress
    genlayer_mod.u256 = _MockU256
    sys.modules["genlayer"] = genlayer_mod

    root = Path(__file__).resolve().parents[1] / "contracts"
    so = importlib.util.spec_from_file_location("ct_policy_oracle_mod", root / "ct_policy_oracle.py")
    o_mod = importlib.util.module_from_spec(so)
    so.loader.exec_module(o_mod)

    sv = importlib.util.spec_from_file_location("cert_bounty_vault_mod", root / "cert_bounty_vault.py")
    v_mod = importlib.util.module_from_spec(sv)
    sv.loader.exec_module(v_mod)

    oracle = o_mod.CTPolicyOracle()
    oracle.audits = {}
    oracle.audit_ids = []
    o_addr = "0x00000000000000000000000000000000000000DD"
    state["contracts"][o_addr] = oracle

    vault = v_mod.CertBountyVault(o_addr)
    vault.programs = {}
    vault.reports = {}
    vault.reported_fingerprints = {}
    vault.program_ids = []
    vault.report_ids = []
    vault.withdrawable = {}

    def set_caller(addr, value_wei=0):
        gl_ns.message.sender_address = _MockAddress(addr)
        gl_ns.message.value = _MockU256(value_wei)

    return o_mod, v_mod, oracle, vault, state, set_caller


CAA_ONLY_PKI_GOOG = json.dumps({
    "Status": 0,
    "Answer": [{"name": "acme.org.", "type": 257, "data": '0 issue "pki.goog"'}],
})
HASH_ROGUE = "a" * 64
HASH_VALID = "b" * 64
HASH_MISSING = "c" * 64

CT_MIXED = json.dumps([
    {
        "cert_sha256": HASH_ROGUE,
        "dns_names": ["acme.org"],
        "issuer": {"name": "C=US, O=Let's Encrypt, CN=R10"},
        "not_before": "2026-11-01T00:00:00Z",
        "not_after": "2027-01-30T00:00:00Z",
    },
    {
        "cert_sha256": HASH_VALID,
        "dns_names": ["acme.org"],
        "issuer": {"name": "C=US, O=Google Trust Services, CN=WR2"},
        "not_before": "2026-11-01T00:00:00Z",
        "not_after": "2027-01-30T00:00:00Z",
    },
])


def test_caa_violation_pays_bounty_and_supersedes_second_report():
    _, _, oracle, vault, state, set_caller = load_caa_env((200, CAA_ONLY_PKI_GOOG), (200, CT_MIXED))
    sponsor = "0x1111111111111111111111111111111111111111"
    r1 = "0x2222222222222222222222222222222222222222"
    r2 = "0x3333333333333333333333333333333333333333"

    set_caller(sponsor, 10**18)
    pid = vault.create_program("acme.org", 10**17)

    # Researcher 1 submits rogue cert
    set_caller(r1)
    a1 = oracle.register_audit("acme.org", HASH_ROGUE)
    set_caller(r1, 10**17)
    rep1 = vault.submit_breach_report(pid, a1)

    # Duplicate cert_sha256 on same program rejected
    set_caller(r2)
    a_dup = oracle.register_audit("acme.org", HASH_ROGUE)
    set_caller(r2, 10**17)
    with raises(ValueError):
        vault.submit_breach_report(pid, a_dup)

    # Researcher 2 submits a second distinct cert before rep1 settles
    set_caller(r2)
    a2 = oracle.register_audit("acme.org", HASH_VALID)
    set_caller(r2, 10**17)
    rep2 = vault.submit_breach_report(pid, a2)

    assert oracle.verify_caa_compliance(a1) == "CAA_VIOLATION"
    assert vault.settle_report(rep1) == "PAID_OUT"
    assert vault.get_withdrawable(r1) == 11 * 10**17
    assert vault.get_program(pid)["status"] == "PAID_OUT"

    # Second outstanding report cannot drain bounty again -> cleanly refunds bond
    assert vault.settle_report(rep2) == "SUPERSEDED_REFUNDED"
    assert vault.get_withdrawable(r2) == 10**17

    set_caller(r1)
    assert vault.withdraw() == 11 * 10**17
    set_caller(r2)
    assert vault.withdraw() == 10**17
    assert len(state["transfers"]) == 2
    assert vault.get_accounting_invariant()["invariant_balanced"] is True


def test_false_alarm_slashes_reporter_bond_and_keeps_bounty_active():
    _, _, oracle, vault, _, set_caller = load_caa_env((200, CAA_ONLY_PKI_GOOG), (200, CT_MIXED))
    sponsor = "0x1111111111111111111111111111111111111111"
    r1 = "0x2222222222222222222222222222222222222222"

    set_caller(sponsor, 10**18)
    pid = vault.create_program("acme.org", 10**17)

    # Compliant cert falsely reported
    set_caller(r1)
    a_ok = oracle.register_audit("acme.org", HASH_VALID)
    set_caller(r1, 10**17)
    rep_ok = vault.submit_breach_report(pid, a_ok)
    assert oracle.verify_caa_compliance(a_ok) == "CAA_COMPLIANT"
    assert vault.settle_report(rep_ok) == "REJECTED_SLASHED"
    assert vault.get_withdrawable(sponsor) == 10**17
    assert vault.get_withdrawable(r1) == 0
    assert vault.get_program(pid)["status"] == "ACTIVE"

    # Non-existent cert fingerprint falsely reported
    set_caller(r1)
    a_miss = oracle.register_audit("acme.org", HASH_MISSING)
    set_caller(r1, 10**17)
    rep_miss = vault.submit_breach_report(pid, a_miss)
    assert oracle.verify_caa_compliance(a_miss) == "CERT_NOT_FOUND"
    assert vault.settle_report(rep_miss) == "REJECTED_SLASHED"
    assert vault.get_withdrawable(sponsor) == 2 * 10**17
    assert vault.get_accounting_invariant()["invariant_balanced"] is True


def test_sponsor_self_report_blocked_and_api_outage_no_fault_refund():
    _, _, oracle, vault, _, set_caller = load_caa_env((503, "err"), (200, CT_MIXED))
    sponsor = "0x1111111111111111111111111111111111111111"
    r1 = "0x2222222222222222222222222222222222222222"

    set_caller(sponsor, 10**18)
    pid = vault.create_program("acme.org", 10**17)
    a1 = oracle.register_audit("acme.org", HASH_ROGUE)

    # Sponsor cannot report against own program
    set_caller(sponsor, 10**17)
    with raises(ValueError):
        vault.submit_breach_report(pid, a1)

    set_caller(r1, 10**17)
    rep = vault.submit_breach_report(pid, a1)
    assert oracle.verify_caa_compliance(a1) == "POLICY_UNAVAILABLE"
    assert vault.settle_report(rep) == "VOIDED_NO_FAULT"
    assert vault.get_withdrawable(r1) == 10**17
    assert vault.get_accounting_invariant()["invariant_balanced"] is True


if __name__ == "__main__":
    passed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print(f"PASS {name}")
            passed += 1
    print(f"\nAll {passed} CAABreachBounty tests passed.")
