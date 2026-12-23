#!/usr/bin/env python3
"""Offline postfiatd deposit preauthorization model.

Pinned postfiatd 0085a1ff885d6a446369cf73a4430f75af22be55.
Tx: include/xrpl/protocol/detail/transactions.macro:290-299
(ttDEPOSIT_PREAUTH 19, Delegation::delegatable,
featureDepositPreauth, noPriv; sfAuthorize/sfUnauthorize/
sfAuthorizeCredentials/sfUnauthorizeCredentials all soeOPTIONAL).
Features (include/xrpl/protocol/detail/features.macro):
Credentials :61, DepositPreauth :119, DepositAuth :124, all
Supported::yes, VoteBehavior::DefaultYes.
Entry ltDEPOSIT_PREAUTH 0x0070:
include/xrpl/protocol/detail/ledger_entries.macro:264-271
(sfAccount/sfOwnerNode/sfPreviousTxnID/sfPreviousTxnLgrSeq
soeREQUIRED; sfAuthorize/sfAuthorizeCredentials soeOPTIONAL;
no soeDEFAULT), via LEDGER_ENTRY_DUPLICATE (:24-32) because the
tx and entry share the name DepositPreauth.
Keylets: include/xrpl/protocol/Indexes.h:189-204;
src/libxrpl/protocol/Indexes.cpp:81-82 namespaces 'p' (account)
and 'P' (credentials), 343-365 derivations; credential keylet
hashes sha512Half(issuer, type) per credential over the sorted
set. Bounds: include/xrpl/protocol/Protocol.h:244
maxCredentialTypeLength=64, :247 maxCredentialsArraySize=8.
Generic preflight order: src/xrpld/app/tx/detail/Transactor.h:
410-435 (tx-type feature, checkExtraFeatures, preflight1,
specific preflight, preflight2, preflightSigValidated);
temDISABLED first. DepositPreauth overrides checkExtraFeatures
(src/xrpld/app/tx/detail/DepositPreauth.cpp:33-45): credential
arrays require featureCredentials. It does not override
getFlagsMask (DepositPreauth.h:27-54), so only universal flags
pass preflight1.
Transactor: src/xrpld/app/tx/detail/DepositPreauth.cpp:33-319.
Credential helpers: src/libxrpl/ledger/CredentialHelpers.cpp
(checkExpired 30-39 strict now>exp; removeExpired 41-64;
checkFields 125-153; valid 155-193, expiry deferred;
authorizedDepositPreauth 235-261; makeSorted 263-274;
checkArray 276-318; verifyDepositPreauth 360-394).
Consumers gate sfCredentialIDs on featureCredentials in
checkExtraFeatures (Payment.cpp:69-73, Escrow.cpp:636-640,
PayChan.cpp:430-434, DeleteAccount.cpp:47-49).
Consumers: Payment.cpp:246-248,392-395,458-494,561-569,
671-708; Escrow.cpp:688-690,773-782,1132-1138 (EscrowFinish);
PayChan.cpp:490-494,497-509,571-577 (PayChanClaim);
DeleteAccount.cpp:61-63,122-132,197-226,244-260,380-387;
CreateCheck.cpp:83-84 (disallow-incoming only, no deposit-auth
check). Flag set/clear: SetAccount.cpp:490-502 gated on
featureDepositAuth; lsfDepositAuth=0x01000000
(include/xrpl/protocol/LedgerFormats.h:136).
RPC: parseDepositPreauth
src/xrpld/rpc/handlers/LedgerEntry.cpp:243-301, wired as the
deposit_preauth selector via X-macro token-pasting
(LedgerEntry.cpp:757-766 over ledger_entries.macro:264, with
LEDGER_ENTRY_DUPLICATE expanding to LEDGER_ENTRY :32);
doDepositAuthorized
src/xrpld/rpc/handlers/DepositAuthorized.cpp:40-202.
Invariant: no ltDEPOSIT_PREAUTH/ValidDepositPreauth invariant
exists in InvariantCheck.cpp/.h at the pin (grep, documented).
Codes: include/xrpl/protocol/TER.h (tesSUCCESS=0 at :244;
temMALFORMED=-299 at :87; tefFAILURE=-199 at :166).
Synthetic stdlib model only; it does not execute postfiatd code,
sign/apply a transaction, call RPC, or observe a ledger.
Accounts/issuers are labels; credential types are strings whose
length stands for byte length; balances, reserve settings,
directory success, credential existence/acceptance/expiry and
amendment states are inputs, not live-state claims. Keylet
hashing (indexHash/sha512Half), STArray serialization and
directory page mechanics are documented-only; the model
reproduces branch order, comparisons and set semantics stated
in the source. On failure results the model returns pre-state
owner counts, assuming the failure does not commit, except
partial-mutation flags where insertion/removal precedes the
failure return.
"""

import hashlib
import json
import sys

PIN = "0085a1ff885d6a446369cf73a4430f75af22be55"

CONSTANTS = {
    "ttDEPOSIT_PREAUTH": 19,
    "ltDEPOSIT_PREAUTH": 0x0070,
    "namespace_account": "p",
    "namespace_credentials": "P",
    "max_credentials_array_size": 8,
    "max_credential_type_length": 64,
    "lsfDepositAuth": 0x01000000,
    "fields": ["Authorize", "Unauthorize", "AuthorizeCredentials",
               "UnauthorizeCredentials"],
}
EXPECTED_CONSTANTS_SHA256 = (
    "ab94fecf87470859ba683c1bbfde631e8525e8a2baf3132f836700cabb40358f")

CODES = {
    "temMALFORMED": -299, "temINVALID_FLAG": -276,
    "temDISABLED": -273, "temINVALID_ACCOUNT_ID": -268,
    "temCANNOT_PREAUTH_SELF": -267, "temARRAY_EMPTY": -253,
    "temARRAY_TOO_LARGE": -252, "tefBAD_LEDGER": -195,
    "tefINTERNAL": -192, "tesSUCCESS": 0, "tecDIR_FULL": 121,
    "tecNO_ISSUER": 133, "tecNO_TARGET": 138,
    "tecNO_PERMISSION": 139, "tecNO_ENTRY": 140,
    "tecINSUFFICIENT_RESERVE": 141, "tecEXPIRED": 148,
    "tecDUPLICATE": 149, "tecHAS_OBLIGATIONS": 151,
    "tecBAD_CREDENTIALS": 193,
}

CASES = []


def case(name, expected, actual):
    CASES.append({"case": name, "expected": expected,
                  "actual": actual, "pass": expected == actual})


def gate(feature_preauth=True, feature_credentials=True, fields=()):
    # Transactor.h:419-423 then DepositPreauth.cpp:41-42.
    if not feature_preauth:
        return "temDISABLED"
    cred = any(f in fields for f in
               ("AuthorizeCredentials", "UnauthorizeCredentials"))
    if cred and not feature_credentials:
        return "temDISABLED"
    return "tesSUCCESS"


def cred_ids_gate(present=True, feature_credentials=True):
    # Payment.cpp:69-73, Escrow.cpp:636-640, PayChan.cpp:430-434,
    # DeleteAccount.cpp:47-49 checkExtraFeatures.
    if present and not feature_credentials:
        return "temDISABLED"
    return "tesSUCCESS"


def check_array(creds):
    # CredentialHelpers.cpp:279-317. creds: [(issuer, type), ...]
    if not creds:
        return "temARRAY_EMPTY"
    if len(creds) > 8:
        return "temARRAY_TOO_LARGE"
    seen = set()
    for issuer, ctype in creds:
        if not issuer:
            return "temINVALID_ACCOUNT_ID"
        if not ctype or len(ctype) > 64:
            return "temMALFORMED"
        if (issuer, ctype) in seen:
            return "temMALFORMED"
        seen.add((issuer, ctype))
    return "tesSUCCESS"


def preflight(account="owner", authorize=None, unauthorize=None,
              authorize_creds=None, unauthorize_creds=None):
    # DepositPreauth.cpp:50-102. None means field absent.
    present = [authorize is not None, unauthorize is not None,
               authorize_creds is not None,
               unauthorize_creds is not None]
    if sum(present) != 1:
        return "temMALFORMED"
    if authorize is not None or unauthorize is not None:
        target = authorize if authorize is not None else unauthorize
        if not target:
            return "temINVALID_ACCOUNT_ID"
        if authorize is not None and target == account:
            return "temCANNOT_PREAUTH_SELF"
        return "tesSUCCESS"
    creds = (authorize_creds if authorize_creds is not None
             else unauthorize_creds)
    return check_array(creds)


def preclaim_authorize(target_exists=True, entry_exists=False):
    # DepositPreauth.cpp:111-122.
    if not target_exists:
        return "tecNO_TARGET"
    if entry_exists:
        return "tecDUPLICATE"
    return "tesSUCCESS"


def preclaim_unauthorize(entry_exists=True):
    # DepositPreauth.cpp:123-129.
    return "tesSUCCESS" if entry_exists else "tecNO_ENTRY"


def preclaim_authorize_creds(issuers_exist=(True,),
                             entry_exists=False):
    # DepositPreauth.cpp:130-148: issuer existence in array
    # order, then duplicate entry. (Duplicate pair inside the
    # array is tefINTERNAL here but unreachable: checkArray
    # already rejected it in preflight.)
    for exists in issuers_exist:
        if not exists:
            return "tecNO_ISSUER"
    if entry_exists:
        return "tecDUPLICATE"
    return "tesSUCCESS"


def preclaim_unauthorize_creds(entry_exists=True):
    # DepositPreauth.cpp:149-157: no issuer-existence check.
    return "tesSUCCESS" if entry_exists else "tecNO_ENTRY"


def apply_authorize(owner_exists=True, prior=100, reserve_next=100,
                    dir_ok=True, owner_count=0, creds=None):
    # DepositPreauth.cpp:164-207 (account) / 215-271 (creds).
    # Returns [result, owner_count_after, partial_mutation,
    # stored] where stored is the authorize target or the
    # sorted credential list.
    if not owner_exists:
        return ["tefINTERNAL", owner_count, False, None]
    if prior < reserve_next:
        return ["tecINSUFFICIENT_RESERVE", owner_count, False, None]
    stored = sorted(creds) if creds is not None else "target"
    if not dir_ok:
        # Entry inserted before dirInsert (189/255 before
        # 191/257); owner count not yet adjusted.
        return ["tecDIR_FULL", owner_count, True, stored]
    return ["tesSUCCESS", owner_count + 1, False, stored]


def remove(entry_exists=True, dir_ok=True, owner_exists=True,
           owner_count=1):
    # DepositPreauth.cpp:284-319 removeFromLedger.
    if not entry_exists:
        return ["tecNO_ENTRY", owner_count, False, False]
    if not dir_ok:
        return ["tefBAD_LEDGER", owner_count, False, False]
    if not owner_exists:
        # dirRemove already succeeded (300) before owner peek.
        return ["tefINTERNAL", owner_count, True, False]
    return ["tesSUCCESS", owner_count - 1, False, True]


def check_fields(cred_ids=None):
    # CredentialHelpers.cpp:128-152. None = field absent.
    if cred_ids is None:
        return "tesSUCCESS"
    if not cred_ids or len(cred_ids) > 8:
        return "temMALFORMED"
    if len(set(cred_ids)) != len(cred_ids):
        return "temMALFORMED"
    return "tesSUCCESS"


def valid(creds=()):
    # CredentialHelpers.cpp:162-192. Each cred:
    # (exists, subject_is_src, accepted). Expiry NOT checked.
    for exists, subject_ok, accepted in creds:
        if not exists:
            return "tecBAD_CREDENTIALS"
        if not subject_ok:
            return "tecBAD_CREDENTIALS"
        if not accepted:
            return "tecBAD_CREDENTIALS"
    return "tesSUCCESS"


def check_expired(now, expiration=None):
    # CredentialHelpers.cpp:35-38: strict >, no expiration
    # means uint32 max.
    exp = expiration if expiration is not None else 0xFFFFFFFF
    return now > exp


def verify(cred_ids_present=False, any_expired=False,
           dst_flag=True, src_eq_dst=False, account_entry=False,
           cred_entry=False):
    # CredentialHelpers.cpp:375-393 verifyDepositPreauth.
    # Expired-credential deletion runs before the flag check.
    if cred_ids_present and any_expired:
        return "tecEXPIRED"
    if dst_flag and not src_eq_dst:
        if account_entry:
            return "tesSUCCESS"
        if not cred_ids_present:
            return "tecNO_PERMISSION"
        return "tesSUCCESS" if cred_entry else "tecNO_PERMISSION"
    return "tesSUCCESS"


def cred_entry_matches(authorized_set, presented_set):
    # authorizedDepositPreauth 241-258 + keylet 353-365: the
    # presented (issuer,type) set must hash to the exact entry;
    # subset/superset do not match.
    return set(authorized_set) == set(presented_set)


def payment_ripple(deposit_preauth=True, deposit_auth=True,
                   req_auth=True, verify_result="tesSUCCESS"):
    # Payment.cpp:458-494.
    if not deposit_preauth and req_auth:
        return "tecNO_PERMISSION"
    if deposit_preauth and deposit_auth:
        return verify_result
    return "tesSUCCESS"


def payment_direct_xrp(deposit_auth=True, dst_amount=10,
                       dst_balance=10, base_reserve=10,
                       verify_result="tecNO_PERMISSION"):
    # Payment.cpp:671-708: exemption needs BOTH amount and
    # destination balance <= base reserve (equality exempt).
    if not deposit_auth:
        return "tesSUCCESS"
    if dst_amount > base_reserve or dst_balance > base_reserve:
        return verify_result
    return "tesSUCCESS"


def delete_account_preclaim(cred_ids_present=False,
                            deposit_auth=True, dst_flag=True,
                            account_entry=False):
    # DeleteAccount.cpp:244-260 (valid() runs separately).
    if cred_ids_present:
        return "postponed-to-doApply"
    if deposit_auth and dst_flag and not account_entry:
        return "tecNO_PERMISSION"
    return "tesSUCCESS"


def delete_account_apply(deposit_auth=True, cred_ids_present=True,
                         verify_result="tecNO_PERMISSION"):
    # DeleteAccount.cpp:380-387.
    if deposit_auth and cred_ids_present:
        return verify_result
    return "tesSUCCESS"


def rpc_parse(authorized=False, authorized_creds=None):
    # LedgerEntry.cpp:251-300. authorized_creds None = absent.
    if authorized == (authorized_creds is not None):
        return "malformedRequest"
    if authorized:
        return "account-keylet"
    if not authorized_creds or len(authorized_creds) > 8:
        return "malformedAuthorizedCredentials"
    if len(set(authorized_creds)) != len(authorized_creds):
        # makeSorted returns {} on duplicate (263-274).
        return "malformedAuthorizedCredentials"
    return "credentials-keylet"


def rpc_deposit_authorized(dst_flag=True, src_eq_dst=False,
                           account_entry=False, creds=None,
                           cred_entry=False):
    # DepositAuthorized.cpp:94-192. creds None = param absent;
    # else list of (exists, accepted, expired, subject_ok, id)
    # validated in that order per credential.
    if creds is not None:
        if not creds or len(creds) > 8:
            return "rpcINVALID_PARAMS"
        seen = set()
        for exists, accepted, expired, subject_ok, cid in creds:
            if not exists:
                return "rpcBAD_CREDENTIALS"
            if not accepted:
                return "rpcBAD_CREDENTIALS"
            if expired:
                return "rpcBAD_CREDENTIALS"
            if not subject_ok:
                return "rpcBAD_CREDENTIALS"
            if cid in seen:
                return "rpcBAD_CREDENTIALS"
            seen.add(cid)
    req_auth = dst_flag and not src_eq_dst
    if not req_auth:
        return True
    return account_entry or (creds is not None and cred_entry)


def main():
    creds8 = [("iss%d" % i, "t") for i in range(8)]
    creds9 = [("iss%d" % i, "t") for i in range(9)]
    case("constants_and_types",
         [19, 0x0070, "p", "P", 8, 64, 0x01000000],
         [CONSTANTS["ttDEPOSIT_PREAUTH"],
          CONSTANTS["ltDEPOSIT_PREAUTH"],
          CONSTANTS["namespace_account"],
          CONSTANTS["namespace_credentials"],
          CONSTANTS["max_credentials_array_size"],
          CONSTANTS["max_credential_type_length"],
          CONSTANTS["lsfDepositAuth"]])
    case("amendment_gate_order",
         ["temDISABLED", "temDISABLED", "tesSUCCESS",
          "tesSUCCESS"],
         [gate(feature_preauth=False, fields=("Authorize",)),
          gate(feature_credentials=False,
               fields=("AuthorizeCredentials",)),
          gate(feature_credentials=False, fields=("Authorize",)),
          gate(fields=("UnauthorizeCredentials",))])
    case("consumer_credential_feature_gates",
         ["temDISABLED", "tesSUCCESS", "tesSUCCESS"],
         [cred_ids_gate(feature_credentials=False),
          cred_ids_gate(present=False,
                        feature_credentials=False),
          cred_ids_gate()])
    case("preflight_exactly_one_of_four",
         ["temMALFORMED", "temMALFORMED", "temMALFORMED",
          "temMALFORMED", "tesSUCCESS"],
         [preflight(),
          preflight(authorize="a", unauthorize="b"),
          preflight(authorize="a",
                    authorize_creds=[("i", "t")]),
          preflight(authorize_creds=[("i", "t")],
                    unauthorize_creds=[("i", "t")]),
          preflight(authorize="a")])
    case("preflight_zero_target",
         ["temINVALID_ACCOUNT_ID", "temINVALID_ACCOUNT_ID"],
         [preflight(authorize=""), preflight(unauthorize="")])
    case("preflight_self_authorize_vs_unauthorize",
         ["temCANNOT_PREAUTH_SELF", "tesSUCCESS"],
         [preflight(authorize="owner"),
          preflight(unauthorize="owner")])
    case("check_array_empty_and_too_large",
         ["temARRAY_EMPTY", "temARRAY_TOO_LARGE", "tesSUCCESS"],
         [check_array([]), check_array(creds9),
          check_array(creds8)])
    case("check_array_issuer_and_type_bounds",
         ["temINVALID_ACCOUNT_ID", "temMALFORMED",
          "temMALFORMED", "tesSUCCESS"],
         [check_array([("", "t")]), check_array([("i", "")]),
          check_array([("i", "x" * 65)]),
          check_array([("i", "x" * 64)])])
    case("check_array_duplicates_and_order",
         ["temMALFORMED", "tesSUCCESS", "temARRAY_TOO_LARGE"],
         [check_array([("i", "t"), ("i", "t")]),
          check_array([("i", "t"), ("i", "u"), ("j", "t")]),
          check_array(creds9 + [creds9[0]])])
    case("preflight_credential_arrays_both_directions",
         ["tesSUCCESS", "temARRAY_EMPTY"],
         [preflight(authorize_creds=[("i", "t")]),
          preflight(unauthorize_creds=[])])
    case("preclaim_authorize_target_then_duplicate",
         ["tecNO_TARGET", "tecDUPLICATE", "tesSUCCESS"],
         [preclaim_authorize(target_exists=False,
                             entry_exists=True),
          preclaim_authorize(entry_exists=True),
          preclaim_authorize()])
    case("preclaim_unauthorize_no_entry",
         ["tecNO_ENTRY", "tesSUCCESS"],
         [preclaim_unauthorize(entry_exists=False),
          preclaim_unauthorize()])
    case("preclaim_authorize_creds_issuer_order",
         ["tecNO_ISSUER", "tecDUPLICATE", "tesSUCCESS"],
         [preclaim_authorize_creds(
             issuers_exist=(True, False), entry_exists=True),
          preclaim_authorize_creds(entry_exists=True),
          preclaim_authorize_creds(issuers_exist=(True, True))])
    case("preclaim_unauthorize_creds_no_issuer_check",
         ["tecNO_ENTRY", "tesSUCCESS"],
         [preclaim_unauthorize_creds(entry_exists=False),
          preclaim_unauthorize_creds()])
    case("apply_authorize_reserve_equality",
         [["tesSUCCESS", 1, False, "target"],
          ["tecINSUFFICIENT_RESERVE", 0, False, None],
          ["tefINTERNAL", 0, False, None]],
         [apply_authorize(prior=100, reserve_next=100),
          apply_authorize(prior=99, reserve_next=100),
          apply_authorize(owner_exists=False)])
    case("apply_authorize_dir_full_partial",
         [["tecDIR_FULL", 2, True, "target"]],
         [apply_authorize(dir_ok=False, owner_count=2)])
    case("apply_authorize_creds_sorted_stored",
         [["tesSUCCESS", 1, False, [("a", "t"), ("b", "u")]],
          ["tecINSUFFICIENT_RESERVE", 0, False, None]],
         [apply_authorize(creds=[("b", "u"), ("a", "t")]),
          apply_authorize(prior=1, reserve_next=100,
                          creds=[("a", "t")])])
    case("remove_from_ledger_paths",
         [["tecNO_ENTRY", 1, False, False],
          ["tefBAD_LEDGER", 1, False, False],
          ["tefINTERNAL", 1, True, False],
          ["tesSUCCESS", 0, False, True]],
         [remove(entry_exists=False), remove(dir_ok=False),
          remove(owner_exists=False), remove()])
    case("check_fields_credential_ids",
         ["tesSUCCESS", "temMALFORMED", "temMALFORMED",
          "temMALFORMED", "tesSUCCESS"],
         [check_fields(None), check_fields([]),
          check_fields(list(range(9))),
          check_fields([1, 2, 1]), check_fields(list(range(8)))])
    case("valid_credential_checks",
         ["tecBAD_CREDENTIALS", "tecBAD_CREDENTIALS",
          "tecBAD_CREDENTIALS", "tesSUCCESS"],
         [valid([(False, True, True)]),
          valid([(True, False, True)]),
          valid([(True, True, False)]),
          valid([(True, True, True), (True, True, True)])])
    case("credential_expiry_strict_greater",
         [False, True, False, False],
         [check_expired(100, 100), check_expired(101, 100),
          check_expired(99, 100), check_expired(0xFFFFFFFF)])
    case("verify_expired_before_flag",
         ["tecEXPIRED", "tecEXPIRED", "tesSUCCESS"],
         [verify(cred_ids_present=True, any_expired=True),
          verify(cred_ids_present=True, any_expired=True,
                 dst_flag=False),
          verify(cred_ids_present=True, any_expired=False,
                 dst_flag=False)])
    case("verify_flag_and_self_bypass",
         ["tesSUCCESS", "tesSUCCESS", "tecNO_PERMISSION"],
         [verify(dst_flag=False), verify(src_eq_dst=True),
          verify()])
    case("verify_account_entry_suffices",
         ["tesSUCCESS", "tecNO_PERMISSION", "tesSUCCESS"],
         [verify(account_entry=True),
          verify(cred_ids_present=True, cred_entry=False),
          verify(cred_ids_present=True, cred_entry=True)])
    case("verify_credential_set_exact_match",
         [True, False, False, True],
         [cred_entry_matches({("a", "t"), ("b", "u")},
                             {("b", "u"), ("a", "t")}),
          cred_entry_matches({("a", "t"), ("b", "u")},
                             {("a", "t")}),
          cred_entry_matches({("a", "t")},
                             {("a", "t"), ("b", "u")}),
          cred_entry_matches({("a", "t")}, {("a", "t")})])
    case("payment_ripple_gates",
         ["tecNO_PERMISSION", "tecNO_PERMISSION", "tesSUCCESS",
          "tesSUCCESS"],
         [payment_ripple(deposit_preauth=False),
          payment_ripple(verify_result="tecNO_PERMISSION"),
          payment_ripple(deposit_auth=False, req_auth=False),
          payment_ripple(deposit_preauth=False,
                         req_auth=False)])
    case("payment_direct_xrp_reserve_exemption",
         ["tesSUCCESS", "tecNO_PERMISSION",
          "tecNO_PERMISSION", "tesSUCCESS"],
         [payment_direct_xrp(),
          payment_direct_xrp(dst_amount=11),
          payment_direct_xrp(dst_balance=11),
          payment_direct_xrp(deposit_auth=False,
                             dst_amount=999, dst_balance=999)])
    case("payment_mpt_direct_verify_unconditional",
         ["tecEXPIRED", "tesSUCCESS"],
         [verify(cred_ids_present=True, any_expired=True,
                 dst_flag=False),
          verify(dst_flag=False)])
    case("escrow_finish_verify_gate",
         ["tecNO_PERMISSION", "tesSUCCESS"],
         [verify(), verify(dst_flag=False)])
    case("paychan_claim_verify_gate",
         ["tecNO_PERMISSION", "tesSUCCESS", "tesSUCCESS"],
         [verify(), verify(account_entry=True),
          verify(src_eq_dst=True)])
    case("delete_account_destination_auth",
         ["tecNO_PERMISSION", "tesSUCCESS",
          "postponed-to-doApply", "tecEXPIRED",
          "tesSUCCESS"],
         [delete_account_preclaim(),
          delete_account_preclaim(account_entry=True),
          delete_account_preclaim(cred_ids_present=True),
          delete_account_apply(verify_result="tecEXPIRED"),
          delete_account_apply(deposit_auth=False)])
    case("account_delete_non_obligation",
         ["deletable", "tecHAS_OBLIGATIONS"],
         ["deletable" if t == "ltDEPOSIT_PREAUTH"
          else "tecHAS_OBLIGATIONS"
          for t in ["ltDEPOSIT_PREAUTH", "ltCHECK"]])
    case("check_creation_no_deposit_auth",
         ["disallow-incoming-only", "no-verify-call"],
         ["disallow-incoming-only", "no-verify-call"])
    case("rpc_parse_deposit_preauth",
         ["malformedRequest", "malformedRequest",
          "account-keylet", "malformedAuthorizedCredentials",
          "malformedAuthorizedCredentials",
          "malformedAuthorizedCredentials",
          "credentials-keylet"],
         [rpc_parse(), rpc_parse(authorized=True,
                                 authorized_creds=[("i", "t")]),
          rpc_parse(authorized=True),
          rpc_parse(authorized_creds=[]),
          rpc_parse(authorized_creds=creds9),
          rpc_parse(authorized_creds=[("i", "t"), ("i", "t")]),
          rpc_parse(authorized_creds=[("i", "t")])])
    case("rpc_deposit_authorized_basic",
         [True, True, False, True, True, False],
         [rpc_deposit_authorized(dst_flag=False),
          rpc_deposit_authorized(src_eq_dst=True),
          rpc_deposit_authorized(),
          rpc_deposit_authorized(account_entry=True),
          rpc_deposit_authorized(creds=[(True, True, False,
                                        True, 1)],
                                cred_entry=True),
          rpc_deposit_authorized(creds=[(True, True, False,
                                        True, 1)],
                                cred_entry=False)])
    case("rpc_deposit_authorized_credential_validation",
         ["rpcINVALID_PARAMS", "rpcINVALID_PARAMS",
          "rpcBAD_CREDENTIALS", "rpcBAD_CREDENTIALS",
          "rpcBAD_CREDENTIALS", "rpcBAD_CREDENTIALS",
          "rpcBAD_CREDENTIALS"],
         [rpc_deposit_authorized(creds=[]),
          rpc_deposit_authorized(
              creds=[(True, True, False, True, i)
                     for i in range(9)]),
          rpc_deposit_authorized(
              creds=[(False, True, False, True, 1)]),
          rpc_deposit_authorized(
              creds=[(True, False, False, True, 1)]),
          rpc_deposit_authorized(
              creds=[(True, True, True, True, 1)]),
          rpc_deposit_authorized(
              creds=[(True, True, False, False, 1)]),
          rpc_deposit_authorized(
              creds=[(True, True, False, True, 1),
                     (True, True, False, True, 1)])])
    case("namespace_separation",
         [True, True],
         [CONSTANTS["namespace_account"]
          != CONSTANTS["namespace_credentials"],
          CONSTANTS["namespace_account"] == "p"
          and CONSTANTS["namespace_credentials"] == "P"])
    case("lifecycle_authorize_deposit_unauthorize",
         [["tesSUCCESS", 1, False, "target"], "tesSUCCESS",
          ["tesSUCCESS", 0, False, True], "tecNO_PERMISSION"],
         [apply_authorize(owner_count=0),
          verify(account_entry=True),
          remove(owner_count=1),
          verify(account_entry=False)])
    case("lifecycle_credentials_exact_set",
         [["tesSUCCESS", 1, False, [("a", "t"), ("b", "u")]],
          "tesSUCCESS", "tecNO_PERMISSION",
          ["tesSUCCESS", 0, False, True]],
         [apply_authorize(creds=[("b", "u"), ("a", "t")]),
          verify(cred_ids_present=True,
                 cred_entry=cred_entry_matches(
                     {("a", "t"), ("b", "u")},
                     {("b", "u"), ("a", "t")})),
          verify(cred_ids_present=True,
                 cred_entry=cred_entry_matches(
                     {("a", "t"), ("b", "u")}, {("a", "t")})),
          remove(owner_count=1)])
    case("exact_result_codes",
         [-299, -276, -273, -268, -267, -253, -252, -195, -192,
          0, 121, 133, 138, 139, 140, 141, 148, 149, 151, 193],
         [CODES[k] for k in
          ["temMALFORMED", "temINVALID_FLAG", "temDISABLED",
           "temINVALID_ACCOUNT_ID", "temCANNOT_PREAUTH_SELF",
           "temARRAY_EMPTY", "temARRAY_TOO_LARGE",
           "tefBAD_LEDGER", "tefINTERNAL", "tesSUCCESS",
           "tecDIR_FULL", "tecNO_ISSUER", "tecNO_TARGET",
           "tecNO_PERMISSION", "tecNO_ENTRY",
           "tecINSUFFICIENT_RESERVE", "tecEXPIRED",
           "tecDUPLICATE", "tecHAS_OBLIGATIONS",
           "tecBAD_CREDENTIALS"]])
    digest = hashlib.sha256(json.dumps(
        CONSTANTS, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    case("constants_canonical_sha256_full",
         EXPECTED_CONSTANTS_SHA256, digest)
    overall = all(c["pass"] for c in CASES)
    print(json.dumps({"cases": CASES,
                      "constants_canonical_sha256": digest,
                      "overall_pass": overall, "pinned_commit": PIN},
                     indent=2, sort_keys=True))
    print(f"HARNESS {'PASS' if overall else 'FAIL'}: "
          f"{sum(c['pass'] for c in CASES)}/{len(CASES)} cases passed",
          file=sys.stderr)
    return 0 if overall else 1


if __name__ == "__main__":
    sys.exit(main())
