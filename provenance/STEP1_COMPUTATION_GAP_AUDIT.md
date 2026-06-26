# ステップ1 全契約・計算ロジック漏れ監査

- 対象版: v3.1.0
- 対象契約ファイル: 17件
- 発見件数: **40件**
- 修正前監査: 入力ZIPを展開した読み取り専用コピーを対象とし、対象17ファイルのSHA-256を別紙へ記録

| ID | 区分 | 漏れ | 所在 | 未定義要素 |
|---|---|---|---|---|
| GAP-COMP-001 | file_digest | raw file SHA-256 rules are absent | contracts/database/schema.sql: content_versions.original_sha256,signed_sha256; correction_payloads.sha256; policy_documents.docx_sha256,pdf_sha256; export_artifacts.sha256; artifact_registry.sha256 | byte domain, streaming algorithm, lowercase hex encoding, comparison method, TOCTOU handling |
| GAP-COMP-002 | file_metrics | file byte size and PDF page count derivation are absent | contracts/database/schema.sql: content_versions.original_size,page_count; correction_payloads.byte_size,page_count; export_artifacts.byte_size; artifact_registry.byte_size | measurement point, parser behavior, encrypted/malformed PDF handling, limits comparison |
| GAP-COMP-003 | storage_path | artifact path derivation is absent | contracts/database/schema.sql: original/signed/staging/policy/integrity/export/artifact paths | relative path grammar, owner binding, traversal rejection, atomic temp/final rename, collision policy |
| GAP-COMP-004 | upload_integrity | X-Content-SHA256 verification is unspecified | contracts/openapi.yaml: correction PDF upload header X-Content-SHA256 | header normalization, digest calculation, constant-time comparison, mismatch status/error, cleanup |
| GAP-COMP-005 | canonical_json | metadata_json canonical serialization is absent | contracts/database/schema.sql: metadata_versions.metadata_json | allowed JSON domain, Unicode handling, key ordering, number representation, UTF-8 encoding, whitespace |
| GAP-COMP-006 | metadata_digest | metadata_sha256 calculation is absent | contracts/database/schema.sql: metadata_versions.metadata_sha256 | canonical input and SHA-256 output rule |
| GAP-COMP-007 | metadata_snapshot | metadata_snapshot_sha256 composition is absent | contracts/database/schema.sql: content_versions.metadata_snapshot_sha256 | captured version/fields, null treatment, canonicalization and digest |
| GAP-COMP-008 | change_snapshot | before_snapshot_sha256 composition is absent | contracts/database/schema.sql + contracts/openapi.yaml: change_requests.before_snapshot_sha256 | snapshot object fields, current pointer capture, canonicalization and digest |
| GAP-COMP-009 | change_snapshot | proposed_snapshot_sha256 composition is absent | contracts/database/schema.sql + contracts/openapi.yaml: change_requests.proposed_snapshot_sha256 | per request_type composition, correction payload reference, null rules, digest and timing |
| GAP-COMP-010 | change_snapshot | result_snapshot_sha256 composition is absent | contracts/database/schema.sql + contracts/openapi.yaml: change_requests.result_snapshot_sha256 | completed-state timing, result pointers, lifecycle state, canonicalization and digest |
| GAP-COMP-011 | query_snapshot | query_snapshot_json canonicalization is absent | contracts/database/schema.sql: export_jobs.query_snapshot_json | default expansion, null inclusion, array ordering, cursor exclusion, canonical serialization |
| GAP-COMP-012 | query_digest | query_sha256 calculation is absent | contracts/database/schema.sql + contracts/openapi.yaml: export_jobs.query_sha256 | canonical query input and SHA-256 rule |
| GAP-COMP-013 | audit_payload | audit payload canonicalization is absent | contracts/database/schema.sql: audit_events.payload_json | required envelope, prohibited secrets, Unicode/number/time normalization, canonical bytes |
| GAP-COMP-014 | audit_hmac | event_hmac calculation is absent | contracts/database/schema.sql + contracts/openapi.yaml: audit_events.previous_hmac,event_hmac | HMAC algorithm, exact field order, length framing, encoding, key selection, comparison |
| GAP-COMP-015 | audit_order | audit event total ordering is absent | contracts/database/schema.sql: audit_segments first/last; audit_events lacks sequence | sequence allocation, concurrent serialization, verifier ordering, deletion/gap detection |
| GAP-COMP-016 | audit_genesis | genesis and cross-segment linkage are absent | contracts/database/schema.sql: audit_segments.chain_head_hmac; audit_events.previous_hmac | first-ever value, new-segment first value, key-change linkage, empty segment semantics |
| GAP-COMP-017 | audit_segment | chain head update/seal semantics are absent | contracts/database/schema.sql: audit_segments chain_head_hmac,first_event_id,last_event_id | head meaning, update transaction, event count, sealing and verification |
| GAP-COMP-018 | key_material | audit HMAC key material format and registry verification are absent | contracts/configuration.yaml + contracts/database/schema.sql: audit HMAC key / audit_key_registry | key bytes/encoding, key_id grammar, fingerprint, secret-to-registry binding, permissions |
| GAP-COMP-019 | key_rotation | retired audit keys cannot be unambiguously located and verified | contracts/database/schema.sql: audit_key_registry active_from,retired_at; audit_segments.key_id | rotation transaction, old key retention, lookup by key_id, retirement, historical full verification |
| GAP-COMP-020 | integrity_expected | expected_sha256 source resolution is absent | contracts/database/schema.sql: integrity_checks artifact_type,owner_type,owner_id,path,expected_sha256 | authoritative source per type, owner/path consistency, snapshot timing |
| GAP-COMP-021 | integrity_actual | actual_sha256/outcome semantics are incomplete and conflict with NOT NULL | contracts/database/schema.sql + contracts/openapi.yaml: integrity_checks.actual_sha256,outcome | raw-byte calculation, missing/error null representation, match decision, constant-time compare |
| GAP-COMP-022 | integrity_details | details_json schema is absent | contracts/database/schema.sql: integrity_checks.details_json | required keys per outcome, error codes, observed size, verifier version |
| GAP-COMP-023 | reviewer_token | reviewer token generation and token_digest are absent | contracts/database/schema.sql + contracts/openapi.yaml: reviewer token fields | CSPRNG bytes, base64url encoding, URL fragment grammar, peppered digest and compare |
| GAP-COMP-024 | access_code | reviewer access code generation/hash/verification are absent | contracts/database/schema.sql + contracts/openapi.yaml: access_code_hash/access_code | entropy, alphabet/length, Argon2id parameters, formatting, verification and rehash |
| GAP-COMP-025 | session_security | session_digest and csrf_digest calculations are absent | contracts/database/schema.sql + contracts/configuration.yaml: sessions and SESSION_HMAC key | token generation, HMAC domain separation, encoding, lookup/verification, revocation |
| GAP-COMP-026 | session_rotation | session HMAC key rotation behavior is absent | contracts/configuration.yaml: PDFAPP_SESSION_HMAC_KEY_FILE | existing-session policy, key version/storage, forced revocation rule |
| GAP-COMP-027 | password_hash | password_hash/password_history algorithms are absent | contracts/database/schema.sql: internal_users.password_hash,password_history.password_hash | Argon2id parameters, PHC encoding, pepper policy, verification, rehash and history comparison |
| GAP-COMP-028 | user_agent_digest | user_agent_sha256 input normalization is absent | contracts/database/schema.sql: review_decisions.user_agent_sha256 | raw header source, truncation, decoding, digest encoding |
| GAP-COMP-029 | counterparty_normalization | counterparty_normalized calculation is absent | contracts/database/schema.sql: metadata_versions.counterparty_normalized | Unicode normalization, whitespace, case folding, punctuation and empty handling |
| GAP-COMP-030 | reviewer_name_normalization | bound_name_normalized calculation is absent | contracts/database/schema.sql: reviewer_slots.bound_name_normalized | Unicode normalization, whitespace, case handling, comparison and raw/display policy |
| GAP-COMP-031 | certificate_metadata | certificate fingerprint/DN/serial extraction is incomplete | contracts/database/schema.sql: signatures subject_dn,issuer_dn,serial_hex,certificate_fingerprint_sha256 | DER source, digest, DN serialization, serial hex case/padding |
| GAP-COMP-032 | signature_validation | validation_result/tsa_used/ltv_enabled derivation is absent | contracts/database/schema.sql + contracts/signature_profiles.yaml: signatures validation fields | validation matrix, trust store, timestamp/revocation result mapping, indeterminate conditions |
| GAP-COMP-033 | artifact_registration | generated artifact registration procedure is absent | contracts/database/schema.sql: export_artifacts and artifact_registry | write/hash/size/register transaction, duplicate/collision handling, integrity after registration |
| GAP-COMP-034 | deterministic_archive | evidence ZIP and backup manifest canonical build are absent | contracts/artifact_catalog.yaml + export/evidence artifacts | entry ordering, timestamp/mode, compression, internal manifest, self-reference exclusion, byte reproducibility |
| GAP-COMP-035 | identifiers_time | ID and timestamp generation rules are absent | schema.sql: all id/*_at columns; OpenAPI pagination/event ordering | UUID form, UTC precision/format, monotonicity and clock source |
| GAP-COMP-036 | versions | version_no and row_version mutation rules are incomplete | schema.sql: version_no,row_version columns | allocation transaction, optimistic concurrency, exact increment, insert default, bypass rejection |
| GAP-COMP-037 | pagination_cursor | cursor generation and validation are absent | contracts/openapi.yaml: list/search next_cursor/cursor | payload fields, sort tie-breaker, expiry, authentication, tamper rejection |
| GAP-COMP-038 | derived_fields | API derived flags/readiness values are unspecified | contracts/openapi.yaml: has_changes,legal_hold_active,approval_quorum,policy_active,signed_available,readiness | authoritative queries, boolean/formula conditions and timing |
| GAP-COMP-039 | job_lease | job lease acquisition/recovery algorithm is absent | schema.sql: signing_jobs/export_jobs lease/state/attempt/row_version fields | atomic claim predicate, lease duration, heartbeat, retry, stale owner and concurrency |
| GAP-COMP-040 | orphan_secret | metadata HMAC secret exists without a consumer or algorithm | contracts/configuration.yaml/docker/scripts: PDFAPP_METADATA_HMAC_KEY_FILE | remove or define responsibility; avoid duplicate integrity primitive and key lifecycle ambiguity |

## 監査結論

カラム・テーブル・enum・トリガー・APIフィールドの存在のみでは、同一入力から同一値を生成し、改変を再現可能に検出できない。上記40件すべてを正式な計算契約と動的試験へ割り当てる。
