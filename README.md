# CAABreachBounty — TLS Certificate Transparency × DNS CAA Security Bounty Primitive for GenLayer

`CAABreachBounty` is a **two-contract composable GenLayer Intelligent Contract system** (`CTPolicyOracle` + `CertBountyVault`) that cross-verifies live **Certificate Transparency (CertSpotter)** TLS certificate issuances against a domain's published **RFC 8659 DNS CAA policy** (Google DoH `type=257`) under `gl.eq_principle.strict_eq`, and settles native **`GEN`** security bounties & anti-spam reporter bonds via a pull-payment ledger.

## Two-Contract Architecture

1. **`contracts/ct_policy_oracle.py` (`CTPolicyOracle`)**:
   - Registers a `(domain, cert_sha256)` audit (`CAA-0001`, ...).
   - Independent validators query **both** `dns.google/resolve?name={domain}&type=CAA` (RFC 8659 `issue` / `issuewild` allowlists) and `api.certspotter.com/v1/issuances` under `gl.eq_principle.strict_eq`.
   - Deterministically maps issuing CA identity against the domain's `issue` / `issuewild` policy (handling wildcards and deny-all `;`) to seal `CAA_VIOLATION`, `CAA_COMPLIANT`, `CERT_NOT_FOUND`, `UNMAPPED_ISSUER`, or `POLICY_UNAVAILABLE`.
2. **`contracts/cert_bounty_vault.py` (`CertBountyVault`)**:
   - Consumes finalized audits synchronously via `gl.get_contract_at(self.oracle).view().get_audit_json(audit_id)`.
   - Domain sponsor funds a native `GEN` bounty pool (`ACTIVE`) with a minimum anti-spam reporter bond (`create_program`).
   - Researchers lock a reporter bond to submit a `PENDING` audit (`submit_breach_report`, blocking sponsor self-reporting and duplicate `cert_sha256` fingerprints).
   - `settle_report()`:
     - `CAA_VIOLATION` -> pays bounty + returns bond to researcher and permanently marks program `PAID_OUT` (other outstanding reports safely refund their bonds as `SUPERSEDED_REFUNDED` without double-draining).
     - `CAA_COMPLIANT` / `CERT_NOT_FOUND` -> slashes reporter bond to domain sponsor while keeping bounty `ACTIVE` (`REJECTED_SLASHED`).
     - `POLICY_UNAVAILABLE` / `UNMAPPED_ISSUER` -> safe no-fault bond refund (`VOIDED_NO_FAULT`).
   - Pull-payment withdrawals via `@gl.evm.contract_interface class _Wallet` (`emit_transfer`) and `get_accounting_invariant()`.

## Live GenLayer StudioNet Deployment & Verification (Chain ID `61999`)

| Contract | Address | Explorer |
| --- | --- | --- |
| **CTPolicyOracle** | `0xbEB4036D90dB00ECD2cFC704C01Ff42ea0d8a4f6` | [Studio Explorer](https://explorer-studio.genlayer.com/address/0xbEB4036D90dB00ECD2cFC704C01Ff42ea0d8a4f6) |
| **CertBountyVault** | `0xDd99b42A799CF345C466064499A82c72Dba57227` | [Studio Explorer](https://explorer-studio.genlayer.com/address/0xDd99b42A799CF345C466064499A82c72Dba57227) |

### Verified Live StudioNet Runs (13/13 `MAJORITY_AGREE`)
- **Program Created (`BPG-0001`)**: `github.com` funded with `1.0000 GEN` bounty and `0.1000 GEN` minimum reporter bond (`0x2ae41983...`).
- **Live Compliant Cert False-Alarm Slash (`CAA-0001` / `RPT-0001`)**: Real CertSpotter issuance `f2f9a159...` (`Let's Encrypt`) verified `CAA_COMPLIANT` (`0x00a936ec...`) -> `REJECTED_SLASHED` (`0x70606a00...`); duplicate fingerprint submission reverted (`0x409a08f2...`, `ERROR`).
- **Fake Fingerprint Slash (`CAA-0002` / `RPT-0002`)**: Non-existent hash verified `CERT_NOT_FOUND` (`0xfab4b22a...`) -> `REJECTED_SLASHED` (`0x533257e1...`).
- **Pull-Payment Withdrawal**: Sponsor withdrew `0.2000 GEN` slashed bonds (`0xfd41af05...`); `get_accounting_invariant()` confirmed `invariant_balanced: true` (`1.2 GEN` deposited = `0.2 GEN` withdrawn + `1.0 GEN` active bounty locked).

## Running Local Tests

```bash
python3 tests/test_caa_breach_bounty.py
```

Covers confirmed `CAA_VIOLATION` bounty payout + superseding second outstanding report without double-drain, `CAA_COMPLIANT` & `CERT_NOT_FOUND` bond slashing, duplicate fingerprint rejection, sponsor self-report block, and API-outage no-fault unwind.

## Scope & Limitations
- Checks leaf domain RFC 8659 `CAA` records via Google DoH against CertSpotter public CT issuances using a deterministic major-CA domain table (`UNMAPPED_ISSUER` fails closed to a no-fault refund rather than mis-slashing). Parent-domain CNAME/zone-tree CAA climbing is outside the current single-query scope.

## License
MIT
