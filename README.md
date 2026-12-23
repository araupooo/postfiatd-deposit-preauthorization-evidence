# Postfiatd deposit preauthorization evidence pack

DepositPreauth authorize/unauthorize (exactly one of four
fields: single account vs credential set, array bounds and
duplicates, reserve/owner-count, exact result codes and branch
order), deposit-authorization checks in consuming paths
(Payment ripple/MPT/direct-XRP, EscrowFinish, PayChanClaim,
AccountDelete; credential validity, strict expiry and error
codes; checks are not a consuming path), ledger entry shape,
keylet derivation, feature gates, generic transactor order,
account-deletion non-obligation, RPC selectors, and negative
cases, at a pinned commit.
Evidence: `evidence/2026-12-23-deposit-preauth/`
(REPORT.md, INDEX.md, harness/model.py,
scripts/verify-upstream-pin.sh, unedited logs, MANIFEST.sha256,
local-copy transcript; the genuine clean-clone check runs in CI,
not in that transcript). CI: harness, upstream pin, manifest,
tamper detection, clean clone; separate tamper-abort
expected-failure workflow.
`ci-evidence.md` at the repository root is a placeholder in this
initial pack: it claims no run IDs or conclusions, and is
completed with the archived CI run evidence (run IDs,
conclusions, key step output, including a run at the final
submitted commit) only after the CI runs complete on the
published repository.
