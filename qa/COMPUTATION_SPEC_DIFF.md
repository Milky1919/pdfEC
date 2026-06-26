# 計算・正規化・検証仕様の修正差分 — v3.1.0 → v3.2.0

## 結果

- 修正前監査対象：`contracts/` 17ファイル＋`contracts/database/schema.sql`
- 発見した未定義ロジック：40件
- 正式計算ルール：40件（CR-001〜CR-040）
- 実SQLite schemaの計算候補カラム：111件、明示binding：111/111、未binding：0
- 動的executor：40/40 PASS

## 正本への主な追記

- `contracts/computation_rules.yaml`を新設し、canonical JSON、ファイルSHA-256、各snapshot/query hash、監査HMAC、鍵ローテーション、完全性照合、認証digest、証明書抽出、成果物登録、UUID/時刻、row_version、cursor、派生値、job leaseを一意に規定した。
- 監査HMACは、長さ枠付きバイナリ列、固定連結順、`uint64_be(event_sequence)`、genesis 64 ASCII zero、segment間head連結、key_id別旧鍵保持を正本化した。
- `schema.sql`へaudit sequence、payload digest、previous HMAC、segment cross-link、key fingerprint、integrity outcome/NULL規則およびDB制約・triggerを追加した。
- `acceptance_tests.yaml`へAT-COMP-001〜040を追加し、HMAC中間改変・削除・誤鍵、旧鍵欠落、原本／署名PDF 1-byte改変を実行可能にした。
- completeness policyは、候補カラムを実SQLite schemaから列挙し、`database_field_bindings`の未bindと各rule bindingsの逆写像不一致をRelease Blockerとする。

## 40件の対応表

| Gap | 所在・問題 | 正式ルール | 動的試験 | 結果 |
|---|---|---|---|---|
| GAP-COMP-001 | `contracts/database/schema.sql: content_versions.original_sha256,signed_sha256; correction_payloads.sha256; policy_documents.docx_sha256,pdf_sha256; export_artifacts.sha256; artifact_registry.sha256` — raw file SHA-256 rules are absent | CR-001 Raw file SHA-256 | AT-COMP-001 | PASS |
| GAP-COMP-002 | `contracts/database/schema.sql: content_versions.original_size,page_count; correction_payloads.byte_size,page_count; export_artifacts.byte_size; artifact_registry.byte_size` — file byte size and PDF page count derivation are absent | CR-002 File size and PDF page count | AT-COMP-002 | PASS |
| GAP-COMP-003 | `contracts/database/schema.sql: original/signed/staging/policy/integrity/export/artifact paths` — artifact path derivation is absent | CR-003 Artifact path and atomic persistence | AT-COMP-003 | PASS |
| GAP-COMP-004 | `contracts/openapi.yaml: correction PDF upload header X-Content-SHA256` — X-Content-SHA256 verification is unspecified | CR-004 X-Content-SHA256 upload verification | AT-COMP-004 | PASS |
| GAP-COMP-005 | `contracts/database/schema.sql: metadata_versions.metadata_json` — metadata_json canonical serialization is absent | CR-005 Canonical JSON PDFAPP-CJ-1 | AT-COMP-005 | PASS |
| GAP-COMP-006 | `contracts/database/schema.sql: metadata_versions.metadata_sha256` — metadata_sha256 calculation is absent | CR-006 Metadata SHA-256 | AT-COMP-006 | PASS |
| GAP-COMP-007 | `contracts/database/schema.sql: content_versions.metadata_snapshot_sha256` — metadata_snapshot_sha256 composition is absent | CR-007 Content metadata snapshot SHA-256 | AT-COMP-007 | PASS |
| GAP-COMP-008 | `contracts/database/schema.sql + contracts/openapi.yaml: change_requests.before_snapshot_sha256` — before_snapshot_sha256 composition is absent | CR-008 Change before snapshot SHA-256 | AT-COMP-008 | PASS |
| GAP-COMP-009 | `contracts/database/schema.sql + contracts/openapi.yaml: change_requests.proposed_snapshot_sha256` — proposed_snapshot_sha256 composition is absent | CR-009 Change proposed snapshot SHA-256 | AT-COMP-009 | PASS |
| GAP-COMP-010 | `contracts/database/schema.sql + contracts/openapi.yaml: change_requests.result_snapshot_sha256` — result_snapshot_sha256 composition is absent | CR-010 Change result snapshot SHA-256 | AT-COMP-010 | PASS |
| GAP-COMP-011 | `contracts/database/schema.sql: export_jobs.query_snapshot_json` — query_snapshot_json canonicalization is absent | CR-011 Export query snapshot canonicalization | AT-COMP-011 | PASS |
| GAP-COMP-012 | `contracts/database/schema.sql + contracts/openapi.yaml: export_jobs.query_sha256` — query_sha256 calculation is absent | CR-012 Export query SHA-256 | AT-COMP-012 | PASS |
| GAP-COMP-013 | `contracts/database/schema.sql: audit_events.payload_json` — audit payload canonicalization is absent | CR-013 Audit payload canonicalization and digest | AT-COMP-013 | PASS |
| GAP-COMP-014 | `contracts/database/schema.sql + contracts/openapi.yaml: audit_events.previous_hmac,event_hmac` — event_hmac calculation is absent | CR-014 Audit event HMAC | AT-COMP-014 | PASS |
| GAP-COMP-015 | `contracts/database/schema.sql: audit_segments first/last; audit_events lacks sequence` — audit event total ordering is absent | CR-015 Audit total order and append serialization | AT-COMP-015 | PASS |
| GAP-COMP-016 | `contracts/database/schema.sql: audit_segments.chain_head_hmac; audit_events.previous_hmac` — genesis and cross-segment linkage are absent | CR-016 Audit genesis and cross-segment linkage | AT-COMP-016 | PASS |
| GAP-COMP-017 | `contracts/database/schema.sql: audit_segments chain_head_hmac,first_event_id,last_event_id` — chain head update/seal semantics are absent | CR-017 Audit segment head and sealing | AT-COMP-017 | PASS |
| GAP-COMP-018 | `contracts/configuration.yaml + contracts/database/schema.sql: audit HMAC key / audit_key_registry` — audit HMAC key material format and registry verification are absent | CR-018 Audit key material and registry binding | AT-COMP-018 | PASS |
| GAP-COMP-019 | `contracts/database/schema.sql: audit_key_registry active_from,retired_at; audit_segments.key_id` — retired audit keys cannot be unambiguously located and verified | CR-019 Audit key rotation and historical verification | AT-COMP-019 | PASS |
| GAP-COMP-020 | `contracts/database/schema.sql: integrity_checks artifact_type,owner_type,owner_id,path,expected_sha256` — expected_sha256 source resolution is absent | CR-020 Integrity expected digest resolution | AT-COMP-020 | PASS |
| GAP-COMP-021 | `contracts/database/schema.sql + contracts/openapi.yaml: integrity_checks.actual_sha256,outcome` — actual_sha256/outcome semantics are incomplete and conflict with NOT NULL | CR-021 Integrity actual digest and outcome | AT-COMP-021 | PASS |
| GAP-COMP-022 | `contracts/database/schema.sql: integrity_checks.details_json` — details_json schema is absent | CR-022 Integrity detail JSON | AT-COMP-022 | PASS |
| GAP-COMP-023 | `contracts/database/schema.sql + contracts/openapi.yaml: reviewer token fields` — reviewer token generation and token_digest are absent | CR-023 Reviewer token generation and digest | AT-COMP-023 | PASS |
| GAP-COMP-024 | `contracts/database/schema.sql + contracts/openapi.yaml: access_code_hash/access_code` — reviewer access code generation/hash/verification are absent | CR-024 Reviewer access code generation and verification | AT-COMP-024 | PASS |
| GAP-COMP-025 | `contracts/database/schema.sql + contracts/configuration.yaml: sessions and SESSION_HMAC key` — session_digest and csrf_digest calculations are absent | CR-025 Session and CSRF token digests | AT-COMP-025 | PASS |
| GAP-COMP-026 | `contracts/configuration.yaml: PDFAPP_SESSION_HMAC_KEY_FILE` — session HMAC key rotation behavior is absent | CR-026 Session-key rotation | AT-COMP-026 | PASS |
| GAP-COMP-027 | `contracts/database/schema.sql: internal_users.password_hash,password_history.password_hash` — password_hash/password_history algorithms are absent | CR-027 Internal password hashing and history | AT-COMP-027 | PASS |
| GAP-COMP-028 | `contracts/database/schema.sql: review_decisions.user_agent_sha256` — user_agent_sha256 input normalization is absent | CR-028 User-Agent SHA-256 | AT-COMP-028 | PASS |
| GAP-COMP-029 | `contracts/database/schema.sql: metadata_versions.counterparty_normalized` — counterparty_normalized calculation is absent | CR-029 Counterparty normalization | AT-COMP-029 | PASS |
| GAP-COMP-030 | `contracts/database/schema.sql: reviewer_slots.bound_name_normalized` — bound_name_normalized calculation is absent | CR-030 Reviewer bound-name normalization | AT-COMP-030 | PASS |
| GAP-COMP-031 | `contracts/database/schema.sql: signatures subject_dn,issuer_dn,serial_hex,certificate_fingerprint_sha256` — certificate fingerprint/DN/serial extraction is incomplete | CR-031 Certificate metadata extraction | AT-COMP-031 | PASS |
| GAP-COMP-032 | `contracts/database/schema.sql + contracts/signature_profiles.yaml: signatures validation fields` — validation_result/tsa_used/ltv_enabled derivation is absent | CR-032 Signature validation result | AT-COMP-032 | PASS |
| GAP-COMP-033 | `contracts/database/schema.sql: export_artifacts and artifact_registry` — generated artifact registration procedure is absent | CR-033 Generated artifact registration | AT-COMP-033 | PASS |
| GAP-COMP-034 | `contracts/artifact_catalog.yaml + export/evidence artifacts` — evidence ZIP and backup manifest canonical build are absent | CR-034 Deterministic evidence ZIP and manifest | AT-COMP-034 | PASS |
| GAP-COMP-035 | `schema.sql: all id/*_at columns; OpenAPI pagination/event ordering` — ID and timestamp generation rules are absent | CR-035 Identifiers and UTC timestamps | AT-COMP-035 | PASS |
| GAP-COMP-036 | `schema.sql: version_no,row_version columns` — version_no and row_version mutation rules are incomplete | CR-036 Version and optimistic row version | AT-COMP-036 | PASS |
| GAP-COMP-037 | `contracts/openapi.yaml: list/search next_cursor/cursor` — cursor generation and validation are absent | CR-037 Authenticated pagination cursor | AT-COMP-037 | PASS |
| GAP-COMP-038 | `contracts/openapi.yaml: has_changes,legal_hold_active,approval_quorum,policy_active,signed_available,readiness` — API derived flags/readiness values are unspecified | CR-038 Derived API values | AT-COMP-038 | PASS |
| GAP-COMP-039 | `schema.sql: signing_jobs/export_jobs lease/state/attempt/row_version fields` — job lease acquisition/recovery algorithm is absent | CR-039 Job lease acquisition and recovery | AT-COMP-039 | PASS |
| GAP-COMP-040 | `contracts/configuration.yaml/docker/scripts: PDFAPP_METADATA_HMAC_KEY_FILE` — metadata HMAC secret exists without a consumer or algorithm | CR-040 Remove orphan metadata HMAC secret | AT-COMP-040 | PASS |

完全な算出式・失敗コード・検証式・bindingは `contracts/computation_rules.yaml`、実行証跡は `qa/computation_rules_report.json` と `qa/computation_rules_results.csv` を正本とする。
