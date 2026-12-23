# Claim index — deposit preauthorization

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`.
Paths: transactors `src/xrpld/app/tx/detail/`, macros
`include/xrpl/protocol/detail/`, helpers as cited.

| Claim | Citation; harness case | Status |
|---|---|---|
| Tx type 19, four optional fields, delegatable, featureDepositPreauth (S1) | transactions.macro:290-299; constants_and_types | documented-only |
| Entry ltDEPOSIT_PREAUTH 0x0070 required/optional, duplicate macro (S1) | ledger_entries.macro:24-32,264-271; constants_and_types | documented-only |
| Keylets namespaces p/P, sorted credential hashes, by-key verbatim (S1) | Indexes.h:189-204; Indexes.cpp:81-82,343-365; namespace_separation | verified |
| Bounds 8 credentials, 64-byte type (S1) | Protocol.h:244,247; constants_and_types | documented-only |
| Generic gate order, credential arrays need featureCredentials (S1) | Transactor.h:410-435; DepositPreauth.cpp:33-45; amendment_gate_order | verified |
| Preflight exactly one of four, temMALFORMED (S2) | DepositPreauth.cpp:50-68; preflight_exactly_one_of_four | verified |
| Zero target temINVALID_ACCOUNT_ID (S2) | DepositPreauth.cpp:70-80; preflight_zero_target | verified |
| Self-authorize temCANNOT_PREAUTH_SELF, self-unauthorize passes (S2) | DepositPreauth.cpp:82-88; preflight_self_authorize_vs_unauthorize | verified |
| checkArray empty/too-large temARRAY_EMPTY/TOO_LARGE (S2) | CredentialHelpers.cpp:279-285; check_array_empty_and_too_large | verified |
| checkArray issuer/type bounds (S2) | CredentialHelpers.cpp:287-306; check_array_issuer_and_type_bounds | verified |
| checkArray duplicate pair, size first (S2) | CredentialHelpers.cpp:279-314; check_array_duplicates_and_order | verified |
| Credential arrays both directions preflight (S2) | DepositPreauth.cpp:90-100; preflight_credential_arrays_both_directions | verified |
| Preclaim authorize tecNO_TARGET before tecDUPLICATE (S3) | DepositPreauth.cpp:111-122; preclaim_authorize_target_then_duplicate | verified |
| Preclaim unauthorize tecNO_ENTRY (S3) | DepositPreauth.cpp:123-129; preclaim_unauthorize_no_entry | verified |
| Preclaim authorize-creds issuer order tecNO_ISSUER (S3) | DepositPreauth.cpp:130-148; preclaim_authorize_creds_issuer_order | verified |
| Preclaim unauthorize-creds no issuer check (S3) | DepositPreauth.cpp:149-157; preclaim_unauthorize_creds_no_issuer_check | verified |
| Apply reserve equality, missing owner tefINTERNAL (S4) | DepositPreauth.cpp:164-179; apply_authorize_reserve_equality | verified |
| Apply dir-full partial mutation (S4) | DepositPreauth.cpp:181-206; apply_authorize_dir_full_partial | verified |
| Apply creds stored sorted, reserve (S4) | DepositPreauth.cpp:215-270; apply_authorize_creds_sorted_stored | verified |
| removeFromLedger paths and partials (S4) | DepositPreauth.cpp:284-319; remove_from_ledger_paths | verified |
| Consumer CredentialIDs featureCredentials gate (S5) | Payment.cpp:69-73; Escrow.cpp:636-640; PayChan.cpp:430-434; DeleteAccount.cpp:47-49; consumer_credential_feature_gates | verified |
| checkFields CredentialIDs bounds/dup temMALFORMED (S5) | CredentialHelpers.cpp:125-153; check_fields_credential_ids | verified |
| valid() exists/subject/accepted tecBAD_CREDENTIALS (S5) | CredentialHelpers.cpp:155-193; valid_credential_checks | verified |
| Credential expiry strict >, equality not expired (S5) | CredentialHelpers.cpp:30-39; credential_expiry_strict_greater | verified |
| verifyDepositPreauth expired before flag tecEXPIRED (S5) | CredentialHelpers.cpp:375-381; verify_expired_before_flag | verified |
| verify flag/self bypass, tecNO_PERMISSION (S5) | CredentialHelpers.cpp:381-393; verify_flag_and_self_bypass | verified |
| Account entry suffices, credential entry fallback (S5) | CredentialHelpers.cpp:383-390; verify_account_entry_suffices | verified |
| Credential set exact match, subset/superset fail (S5) | CredentialHelpers.cpp:235-261; Indexes.cpp:353-365; verify_credential_set_exact_match | verified |
| Payment ripple gates featureDepositPreauth/Auth (S6) | Payment.cpp:458-494; payment_ripple_gates | verified |
| Payment direct XRP reserve exemption equality (S6) | Payment.cpp:671-708; payment_direct_xrp_reserve_exemption | verified |
| Payment MPT-direct verify unconditional (S6) | Payment.cpp:561-569; payment_mpt_direct_verify_unconditional | verified |
| EscrowFinish verify gate, finisher as src (S6) | Escrow.cpp:688-690,773-782,1132-1138; escrow_finish_verify_gate | verified |
| PayChanClaim verify gate, legacy disallow-XRP (S6) | PayChan.cpp:490-509,560-577; paychan_claim_verify_gate | verified |
| AccountDelete destination auth preclaim/doApply (S6) | DeleteAccount.cpp:244-260,380-387; delete_account_destination_auth | verified |
| Account-delete non-obligation ltDEPOSIT_PREAUTH (S6) | DeleteAccount.cpp:122-132,197-226; account_delete_non_obligation | verified |
| Checks not a consuming path (S6) | CreateCheck.cpp:82-85; grep no verify call; check_creation_no_deposit_auth | documented-only |
| RPC parseDepositPreauth exactly-one, bounds, dup (S7) | LedgerEntry.cpp:243-301,757-766; rpc_parse_deposit_preauth | verified |
| RPC deposit_authorized basic decision (S7) | DepositAuthorized.cpp:94-96,185-192; rpc_deposit_authorized_basic | verified |
| RPC deposit_authorized credential validation order (S7) | DepositAuthorized.cpp:100-182; rpc_deposit_authorized_credential_validation | verified |
| No ltDEPOSIT_PREAUTH invariant (S7) | InvariantCheck.cpp/.h grep; constants_and_types | documented-only |
| Lifecycle authorize/deposit/unauthorize (S3-S5) | DepositPreauth.cpp:164-319; CredentialHelpers.cpp:360-394; lifecycle_authorize_deposit_unauthorize | verified |
| Lifecycle credentials exact set (S4-S5) | DepositPreauth.cpp:215-279; lifecycle_credentials_exact_set | verified |
| Exact TER values (S8) | TER.h:87,166,244 anchors; exact_result_codes | documented-only |
| Constants digest full SHA-256 | harness/model.py; constants_canonical_sha256_full | verified |
