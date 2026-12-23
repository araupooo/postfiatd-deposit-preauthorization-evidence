# Postfiatd deposit preauthorization: source-traced evidence

Pinned upstream: postfiatorg/postfiatd
`0085a1ff885d6a446369cf73a4430f75af22be55`. All file:line
citations below were verified by grep/direct reads on a local
checkout of that commit. Labels: [FAKTA] verified in source,
[ESTIMASI] modelled/reported number, [ANALISIS] interpretation.
Harness: `harness/model.py`, 41 cases, synthetic stdlib model;
it does not execute postfiatd code or observe any ledger.
Transactor paths below are `src/xrpld/app/tx/detail/` and macro
paths `include/xrpl/protocol/detail/` unless given in full.

## S1. Types, entry, keylets, gates

[FAKTA] ttDEPOSIT_PREAUTH 19, Delegation::delegatable,
featureDepositPreauth, noPriv; sfAuthorize, sfUnauthorize,
sfAuthorizeCredentials, sfUnauthorizeCredentials all
soeOPTIONAL (transactions.macro:290-299). No field is required
by the macro; exactly-one is enforced in preflight (S2).
[FAKTA] featureCredentials (features.macro:61),
featureDepositPreauth (:119) and featureDepositAuth (:124) are
Supported::yes, VoteBehavior::DefaultYes; activation on any
live network is not claimed here.
[FAKTA] ltDEPOSIT_PREAUTH 0x0070 entry
(ledger_entries.macro:264-271): sfAccount, sfOwnerNode,
sfPreviousTxnID, sfPreviousTxnLgrSeq soeREQUIRED; sfAuthorize
and sfAuthorizeCredentials soeOPTIONAL; no soeDEFAULT. It uses
LEDGER_ENTRY_DUPLICATE because tx and entry share the name
DepositPreauth (ledger_entries.macro:24-32).
[FAKTA] Keylets (include/xrpl/protocol/Indexes.h:189-204;
src/libxrpl/protocol/Indexes.cpp:343-365): account form is
indexHash(namespace 'p', owner, preauthorized); credential form
is indexHash(namespace 'P', owner, hashes) where each hash is
sha512Half(issuer, credentialType) over the sorted
(issuer, type) set (comment :351: credentials should be sorted
via credentials::makeSorted); by-key form is the key verbatim.
Namespaces 'p'/'P' are Indexes.cpp:81-82, so an account entry
can never satisfy a credential lookup or vice versa [ANALISIS
from distinct namespaces].
[FAKTA] Bounds: maxCredentialTypeLength = 64 and
maxCredentialsArraySize = 8 (include/xrpl/protocol/
Protocol.h:244,247).
[FAKTA] Generic preflight order: tx-type feature,
checkExtraFeatures, preflight1, specific preflight, preflight2,
preflightSigValidated (Transactor.h:410-435), temDISABLED
first. DepositPreauth overrides checkExtraFeatures
(DepositPreauth.cpp:33-45): if either credential array is
present and featureCredentials is off, temDISABLED; the
account-only form needs only featureDepositPreauth. It does
not override getFlagsMask (DepositPreauth.h:27-54), so only
universal flags pass preflight1 [ANALISIS from override
absence].
[FAKTA] The destination-side flag is lsfDepositAuth =
0x01000000 (include/xrpl/protocol/LedgerFormats.h:136), set or
cleared by AccountSet asfDepositAuth only while
featureDepositAuth is enabled (SetAccount.cpp:490-502); with
the feature off the flag bits are silently not applied
[ANALISIS from the gated block].

## S2. Preflight: exactly one of four

[FAKTA] Preflight (DepositPreauth.cpp:47-103) counts the four
fields; total != 1 -> temMALFORMED (61-68), so both-fields,
neither-field and mixed account+credential forms all fail the
same way. Account form: zero target -> temINVALID_ACCOUNT_ID
(73-80); authorize target == sfAccount ->
temCANNOT_PREAUTH_SELF (82-88). The self check applies only to
sfAuthorize, so unauthorizing oneself passes preflight (and
then needs a matching entry in preclaim, which self-authorize
could never have created) [ANALISIS].
[FAKTA] Credential form delegates to
credentials::checkArray(array, maxCredentialsArraySize)
(90-100; src/libxrpl/ledger/CredentialHelpers.cpp:276-318):
empty -> temARRAY_EMPTY, size > 8 -> temARRAY_TOO_LARGE
(size checked first, 279-285); then per element in order:
zero issuer -> temINVALID_ACCOUNT_ID (290-297), credential
type empty or > 64 bytes -> temMALFORMED (299-306), duplicate
(issuer, type) pair -> temMALFORMED (308-314). Same issuer
with different types, or same type from different issuers, is
not a duplicate [ANALISIS from pair hashing].

## S3. Preclaim

[FAKTA] Authorize account (111-122): target account missing
-> tecNO_TARGET; entry already exists -> tecDUPLICATE, in
that order. Unauthorize account (123-129): entry missing ->
tecNO_ENTRY; no check that the target account still exists
[ANALISIS from absence].
[FAKTA] AuthorizeCredentials (130-148): each issuer must
exist, first missing in array order -> tecNO_ISSUER; a
duplicate pair inside the array would return tefINTERNAL
(139-141) but is unreachable because checkArray rejected it
in preflight [ANALISIS]; then existing entry for the sorted
set -> tecDUPLICATE. The credential objects themselves need
not exist, be accepted, or be unexpired at authorize time;
only issuer accounts are checked [ANALISIS from 130-148].
[FAKTA] UnauthorizeCredentials (149-157): entry for the
sorted set missing -> tecNO_ENTRY; no issuer-existence check,
asymmetric with authorize [ANALISIS]. Because the keylet is
over the sorted set, array order in the tx does not matter
for either direction [ANALISIS from makeSorted + keylet].

## S4. doApply: reserve, entry shape, removal

[FAKTA] Authorize (account 164-207, credentials 215-271):
missing owner account -> tefINTERNAL; prior balance must
cover accountReserve(ownerCount+1), equality passes, else
tecINSUFFICIENT_RESERVE (174-179 / 225-230); prior balance is
used so fees may dip into reserve (comment 170-172). One
entry costs exactly one owner-count increment regardless of
credential count [ANALISIS from single adjustOwnerCount +1 at
206/270].
[FAKTA] Entry fields: sfAccount = owner plus sfAuthorize =
target (187-188), or sfAccount plus sfAuthorizeCredentials =
the sorted array rebuilt as inner sfCredential objects with
sfIssuer/sfCredentialType (235-253); stored order is sorted,
not tx order [ANALISIS]. Insert precedes owner-dirInsert;
dirInsert failure -> tecDIR_FULL after insert (189-201 /
255-265), so the model flags partial mutation; sfOwnerNode
set from the page, owner count +1 only on full success.
[FAKTA] Unauthorize both forms delegate to removeFromLedger
(208-214, 272-279; body 284-319): entry missing -> tecNO_ENTRY
(291-296, defensive; preclaim checked); owner dirRemove
failure -> tefBAD_LEDGER (300-306); owner account missing ->
tefINTERNAL after the directory link was already removed
(309-311, partial); owner count -1, erase, tesSUCCESS
(313-318). Removal never checks reserve and refunds the
owner-count increment [ANALISIS].

## S5. Credential helpers for consuming paths

[FAKTA] sfCredentialIDs is soeOPTIONAL on Payment
(transactions.macro:46,58), EscrowFinish (:80,89),
PaymentChannelClaim (:231,241) and AccountDelete (:319,326);
it is absent from CheckCreate/CashCheck fields [ANALISIS from
macro reads]. Each consuming tx gates sfCredentialIDs on
featureCredentials in checkExtraFeatures (Payment.cpp:69-73,
Escrow.cpp:636-640, PayChan.cpp:430-434,
DeleteAccount.cpp:47-49), so presenting credential IDs with
the amendment off is temDISABLED before preflight [ANALISIS
from generic order S1].
[FAKTA] credentials::checkFields (CredentialHelpers.cpp:
125-153): absent -> tesSUCCESS; empty or > 8 -> temMALFORMED;
duplicate IDs -> temMALFORMED. Note the contrast with
checkArray: empty/too-large CredentialIDs are temMALFORMED,
not temARRAY_EMPTY/temARRAY_TOO_LARGE [ANALISIS].
[FAKTA] credentials::valid (155-193), run in preclaim with
src = tx sfAccount: credential missing, subject != src, or
not lsfAccepted -> tecBAD_CREDENTIALS, per credential in
order; expiry is explicitly deferred to doApply (comment
189).
[FAKTA] checkExpired (30-39): expired iff parentCloseTime >
expiration, strict; equality is not expired; absent
expiration means uint32 max. removeExpired (41-64) deletes
expired presented credentials from the ledger (even if the
tx then fails, comment 57) and reports whether any were
found.
[FAKTA] verifyDepositPreauth (360-394): first, if
sfCredentialIDs present and any presented credential is
expired, delete it and return tecEXPIRED (375-379) — this
runs before and regardless of the destination flag, so
presenting an expired credential fails even a deposit that
needed no authorization [ANALISIS from branch order]. Then,
only if destination has lsfDepositAuth and src != dst: an
account entry keylet::depositPreauth(dst, src) suffices;
without credential IDs -> tecNO_PERMISSION; with them,
authorizedDepositPreauth (235-261) builds the sorted
(issuer, type) set from the presented credential objects and
requires the exact credential entry, else tecNO_PERMISSION.
Subset or superset of an authorized set does not match,
because the keylet hashes the whole set [ANALISIS]. Missing
credential object or duplicate pair inside
authorizedDepositPreauth is tefINTERNAL (247-253, defensive;
valid() and checkFields already screened both).
[FAKTA] makeSorted (263-274) returns an empty set on duplicate
pair; callers that must distinguish that check emptiness
(RPC, S7).

## S6. Consuming paths

[FAKTA] Payment: checkFields in preflight (Payment.cpp:
246-248), valid() in preclaim (392-395). Ripple/IOU path:
if featureDepositPreauth off and destination requires auth
(lsfDepositAuth and featureDepositAuth, 458-461), ripple
payment -> tecNO_PERMISSION (470-471); if both features on,
verifyDepositPreauth runs before RippleCalc (478-494).
MPT-direct path calls verifyDepositPreauth unconditionally
after requireAuth/canTransfer (561-569), so expired-credential
deletion/tecEXPIRED applies there even without the flag
[ANALISIS from S5 order]. Direct XRP path (671-708): only
while featureDepositAuth on; exemption when BOTH amount and
destination balance are <= base reserve (accountReserve(0)),
equality exempt, otherwise verifyDepositPreauth (693-707) —
the anti-wedge rule, comment 673-690.
[FAKTA] EscrowFinish: checkFields in preflightSigValidated
(Escrow.cpp:688-690), valid() in preclaim only while
featureCredentials on (773-782), verifyDepositPreauth in
doApply only while featureDepositAuth on, with src = tx
account (the finisher, who may be a third party) and dst =
escrow destination (1126-1138). Credential IDs therefore must
belong to the finisher, not the escrow creator [ANALISIS from
valid() src = sfAccount]. EscrowCreate has no sfCredentialIDs
and no deposit-auth check; authorization is judged at finish
[ANALISIS from macro + grep].
[FAKTA] PayChanClaim: checkFields in preflight (PayChan.cpp:
490-492); preclaim valid() only while featureCredentials on,
else base preclaim (497-509); doApply verifyDepositPreauth
only while featureDepositAuth on, src = tx account, dst =
channel destination, inside the sfBalance branch after
funds/signature checks (560-577). With featureDepositAuth
off, the legacy lsfDisallowXRP check applies instead
(564-569).
[FAKTA] AccountDelete: checkFields in preflight
(DeleteAccount.cpp:61-63); valid() always in preclaim
(244-247); without credential IDs, destination lsfDepositAuth
(featureDepositAuth on) without an account entry ->
tecNO_PERMISSION in preclaim (251-260); with credential IDs
the check is postponed to doApply verifyDepositPreauth,
gated on featureDepositAuth (249-250 comment, 380-387), so
expired credentials surface as tecEXPIRED there [ANALISIS].
[FAKTA] Checks are not a consuming path: CreateCheck preclaim
checks only lsfDisallowIncomingCheck under
featureDisallowIncoming (CreateCheck.cpp:82-85), and neither
CreateCheck nor CashCheck calls verifyDepositPreauth or
checks lsfDepositAuth (grep, no matches), so a check can be
created for, and cashed into, a deposit-auth destination
without preauthorization [ANALISIS from absence].
[FAKTA] Account deletion obligation: ltDEPOSIT_PREAUTH is in
nonObligationDeleter (DeleteAccount.cpp:197-226, case
211-212) via removeDepositPreauthFromLedger (122-132) ->
DepositPreauth::removeFromLedger, so owned preauth entries
are deleted with the account (owner count -1 each) rather
than blocking deletion as tecHAS_OBLIGATIONS (351-352)
[ANALISIS]. Entries where the deleted account is the
authorized party live in the owner's directory, not the
deleted account's, and are untouched [ANALISIS from directory
placement S4].

## S7. RPC and invariant

[FAKTA] RPC ledger_entry selector `deposit_preauth` is wired
by X-macro token-pasting (LedgerEntry.cpp:757-766 over
ledger_entries.macro:264, LEDGER_ENTRY_DUPLICATE expanding to
LEDGER_ENTRY at :32) to parseDepositPreauth
(LedgerEntry.cpp:243-301): non-object means hex object ID
(246-249); object form requires exactly one of `authorized`
and `authorized_credentials`, else malformedRequest
(251-258); `authorized` builds the account keylet (267-276);
`authorized_credentials` must be 1-8 entries, duplicates make
makeSorted empty and are rejected as
malformedAuthorizedCredentials (278-300).
[FAKTA] RPC deposit_authorized (DepositAuthorized.cpp:40-202):
source/destination must exist (80-92); credentials param, if
present, must be a non-empty array of at most 8 hex IDs
(100-117), each credential must exist, be accepted, be
unexpired (checkExpired against parentCloseTime), belong to
source, and not duplicate (issuer, type), else
rpcBAD_CREDENTIALS in that per-credential order (140-182) —
note accepted/expiry are checked before subject here, unlike
valid() [ANALISIS]. Result: authorized unless destination
has lsfDepositAuth and src != dst, in which case account
entry OR exact credential entry decides (94-96, 185-192). The
RPC does not consult featureDepositAuth/featureDepositPreauth
[ANALISIS from absence in 40-202].
[FAKTA] No ltDEPOSIT_PREAUTH / ValidDepositPreauth invariant
exists in InvariantCheck.cpp/.h at the pin (grep, no
matches); deposit preauth state is guarded by the transactors
and helpers above, documented-only here.

## S8. Result codes

[FAKTA] Exact TER values counted from enum anchors in
include/xrpl/protocol/TER.h (temMALFORMED = -299 at :87,
tefFAILURE = -199 at :166, tesSUCCESS = 0 at :244):
temMALFORMED -299, temINVALID_FLAG -276, temDISABLED -273,
temINVALID_ACCOUNT_ID -268, temCANNOT_PREAUTH_SELF -267,
temARRAY_EMPTY -253, temARRAY_TOO_LARGE -252, tefBAD_LEDGER
-195, tefINTERNAL -192, tesSUCCESS 0, tecDIR_FULL 121,
tecNO_ISSUER 133, tecNO_TARGET 138, tecNO_PERMISSION 139,
tecNO_ENTRY 140, tecINSUFFICIENT_RESERVE 141, tecEXPIRED 148,
tecDUPLICATE 149, tecHAS_OBLIGATIONS 151, tecBAD_CREDENTIALS
193. Literal table, documented-only.

## What this does not prove

- No live-network behaviour: amendment activation, reserve
  amounts, close times and balances are inputs, not observed.
- Keylet hashing (indexHash/sha512Half), STArray/STObject
  serialization, directory page mechanics beyond insert/remove
  success: documented-only, not reproduced.
- Credential creation/acceptance lifecycle, RippleCalc/flow,
  MPT requireAuth/canTransfer, escrow condition/fulfillment
  and PayChan signature internals: documented-only, modelled
  as inputs where they gate the deposit-auth check.
- Delegation/signature authorization, generic invariants,
  RPC dispatch beyond parseDepositPreauth/deposit_authorized
  wiring: documented-only.
- Failure-state owner counts assume non-commit except flagged
  partial directory mutations [ANALISIS assumption, stated].
