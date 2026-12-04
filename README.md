# CAABreachBounty — TLS Certificate Transparency × DNS CAA Security Bounty Primitive for GenLayer

`CAABreachBounty` is a **two-contract composable GenLayer Intelligent Contract system** (`CTPolicyOracle` + `CertBountyVault`) that cross-verifies live **Certificate Transparency (CertSpotter)** TLS certificate issuances against a domain's published **RFC 8659 DNS CAA policy** (Google DoH `type=257`) under `gl.eq_principle.strict_eq`, and settles native **`GEN`** security bounties & anti-spam reporter bonds via a pull-payment ledger.

## Two-Contract Architecture

1. **`contracts/ct_policy_oracle.py` (`CTPolicyOracle`)**:
   - Registers a `(domain, cert_sha256)` audit (`CAA-0001`, ...).
   - Independent validators query **both** `dns.google/resolve?name={domain}&type=CAA` (RFC 8659 `issue` / `issuewild` allowlists) and `api.certspotter.com/v1/issuances` under `gl.eq_principle.strict_eq`.
   - **Strict RFC 8659 Scope Semantics**:
     - Wildcard certificates (`*.domain`) check `issuewild` when present, falling back to `issue`.
     - Non-wildcard certificates check **only** `issue`; `issuewild`-only records impose no restriction on non-wildcard certificates and never trigger false bounty payouts.
   - **Fail-Safe Nonzero DNS Status & Malformed HTTP-200 Handling**:
     - Nonzero DNS `Status` (e.g., `Status: 2` SERVFAIL, `Status: 3` NXDOMAIN) and malformed or unexpected HTTP-200 DNS/CT payloads deterministically seal as `POLICY_UNAVAILABLE` rather than misclassifying as `CAA_COMPLIANT` or crashing and stranding the audit in `PENDING`.
2. **`contracts/cert_bounty_vault.py` (`CertBountyVault`)**:
   - Consumes finalized audits synchronously via `gl.get_contract_at(self.oracle).view().get_audit_json(audit_id)`.
   - Domain sponsor funds a native `GEN` bounty pool (`ACTIVE`) with a minimum anti-spam reporter bond (`create_program`).
   - Researchers lock a reporter bond to submit a `PENDING` audit (`submit_breach_report`, blocking sponsor self-reporting and duplicate `cert_sha256` fingerprints while active/settled).
   - `settle_report()`:
     - `CAA_VIOLATION` -> pays bounty + returns bond to researcher and permanently marks program `PAID_OUT` (other outstanding reports safely refund their bonds as `SUPERSEDED_REFUNDED` without double-draining).
     - `CAA_COMPLIANT` / `CERT_NOT_FOUND` -> slashes reporter bond to domain sponsor while keeping bounty `ACTIVE` (`REJECTED_SLASHED`).
     - `POLICY_UNAVAILABLE` / `UNMAPPED_ISSUER` -> safe no-fault bond refund (`VOIDED_NO_FAULT`) and releases the fingerprint lock so transient outages do not permanently block reporting.
   - **Bounded Pending Refund Path (`refund_expired_pending_report`)**:
     - Uses trusted chain time (`gl.message_raw["datetime"]`) to provide a 24-hour (`86,400s`) no-fault refund escape hatch (`EXPIRED_NO_FAULT`) if an oracle audit remains `PENDING`, ensuring reporter bonds can never be locked permanently.
   - Pull-payment withdrawals via `@gl.evm.contract_interface class _Wallet` (`emit_transfer`) and `get_accounting_invariant()`.

## Live GenLayer StudioNet Deployment & Verification (Chain ID `61999`)

| Contract | Address | Explorer |
| --- | --- | --- |
| **CTPolicyOracle** | `0xA5A68766761AB7ed39b7208F2B1d52174ED30E95` | [Studio Explorer](https://explorer-studio.genlayer.com/address/0xA5A68766761AB7ed39b7208F2B1d52174ED30E95) |
| **CertBountyVault** | `0x9624742aA22F3Ce4A03b080cf05Ee0b354B4aa86` | [Studio Explorer](https://explorer-studio.genlayer.com/address/0x9624742aA22F3Ce4A03b080cf05Ee0b354B4aa86) |

### Verified Live StudioNet Runs (20/20 `MAJORITY_AGREE`)
- **Program Created (`BPG-0001`)**: `github.com` funded with `1.0000 GEN` bounty and `0.1000 GEN` minimum reporter bond (`0xf2aa748a...`).
- **Live Compliant Cert False-Alarm Slash (`CAA-0001` / `RPT-0001`)**: Real CertSpotter issuance `f2f9a159...` (`Let's Encrypt`) verified `CAA_COMPLIANT` (`0xc3493cda...`) -> `REJECTED_SLASHED` (`0x2cc2a3d7...`); duplicate fingerprint submission reverted (`0xbff959e6...`, `ERROR`) and early pending refund before 24h chain-time delay reverted (`0x9a274e47...`, `ERROR`).
- **Fake Fingerprint Slash (`CAA-0002` / `RPT-0002`)**: Non-existent hash verified `CERT_NOT_FOUND` (`0x4ff8a56c...`) -> `REJECTED_SLASHED` (`0x30239c6d...`).
- **Nonzero DNS Status No-Fault Refund (`BPG-0002` / `CAA-0003` / `RPT-0003`)**: Querying `nonexistent-caa-test-20261204.invalid` returned Google DoH `Status: 3` -> sealed `POLICY_UNAVAILABLE` (`doh_dns_status_3`, `0x6774be8c...`) -> `VOIDED_NO_FAULT` (`0x9dd87e61...`) refunding the `0.1000 GEN` bond instead of slashing.
- **Pull-Payment Withdrawals**: Sponsor withdrew `0.2000 GEN` slashed bonds (`0x06dd25fc...`); Researcher withdrew `0.1000 GEN` no-fault refund (`0xd937e2e0...`); `get_accounting_invariant()` confirmed `invariant_balanced: true` (`1.8 GEN` deposited = `0.3 GEN` withdrawn + `1.5 GEN` active bounties locked).

## Running Local Tests

```bash
python3 tests/test_caa_breach_bounty.py
```

Covers all 6 unit & regression suites:
1. Confirmed `CAA_VIOLATION` bounty payout + superseding second outstanding report without double-drain.
2. `CAA_COMPLIANT` & `CERT_NOT_FOUND` bond slashing while keeping program `ACTIVE`.
3. **Regression (1)**: Nonzero DNS `Status` (`Status: 2` SERVFAIL) -> `POLICY_UNAVAILABLE` + `VOIDED_NO_FAULT` bond refund (and fingerprint unlock for retry).
4. **Regression (2)**: `issuewild`-only records (`0 issuewild "pki.goog"` and `0 issuewild ";"`) do not trigger bounty payout for non-wildcard certificates, while still flagging unauthorized wildcard certificates.
5. **Regression (3)**: 7 malformed/unexpected HTTP-200 DNS & CT payload cases -> `POLICY_UNAVAILABLE` + `VOIDED_NO_FAULT` bond refund, plus bounded 24h chain-time `refund_expired_pending_report` (`EXPIRED_NO_FAULT`) and double-withdrawal protection.
6. Sponsor self-report block & HTTP 503 outage no-fault unwind.

## Scope & Limitations
- Checks leaf domain RFC 8659 `CAA` records via Google DoH against CertSpotter public CT issuances using a deterministic major-CA domain table (`UNMAPPED_ISSUER` fails closed to a no-fault refund rather than mis-slashing). Parent-domain CNAME/zone-tree CAA climbing is outside the current single-query scope.

## License
MIT
