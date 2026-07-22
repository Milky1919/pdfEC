PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA busy_timeout = 5000;

CREATE TABLE document_states(value TEXT PRIMARY KEY) STRICT;
INSERT INTO document_states(value) VALUES
 ('draft'),('reviewing'),('signing'),('signed'),('expired'),('logically_deleted'),('purged');
CREATE TABLE content_version_states(value TEXT PRIMARY KEY) STRICT;
INSERT INTO content_version_states(value) VALUES
 ('uploaded'),('reviewing'),('approved'),('signing'),('signed'),('superseded'),('voided'),('quarantined');
CREATE TABLE signing_job_states(value TEXT PRIMARY KEY) STRICT;
INSERT INTO signing_job_states(value) VALUES ('queued'),('running'),('succeeded'),('failed'),('cancelled');
CREATE TABLE export_job_states(value TEXT PRIMARY KEY) STRICT;
INSERT INTO export_job_states(value) VALUES ('queued'),('running'),('succeeded'),('failed'),('expired');
CREATE TABLE change_request_states(value TEXT PRIMARY KEY) STRICT;
INSERT INTO change_request_states(value) VALUES
 ('draft'),('submitted'),('under_review'),('approved'),('rejected'),('executing'),('completed'),('failed'),('cancelled');
CREATE TABLE artifact_types(value TEXT PRIMARY KEY) STRICT;
INSERT INTO artifact_types(value) VALUES
 ('original_pdf'),('signed_pdf'),('metadata_snapshot'),('policy_docx'),('policy_pdf'),
 ('export_csv'),('export_json'),('export_pdf'),('evidence_zip'),('backup_manifest'),('audit_segment');

CREATE TABLE internal_users(
 id TEXT PRIMARY KEY,
 username TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
 created_at TEXT NOT NULL,
 row_version INTEGER NOT NULL DEFAULT 1 CHECK(row_version >= 1)
) STRICT;
CREATE TABLE user_roles(
 user_id TEXT NOT NULL REFERENCES internal_users(id) ON DELETE RESTRICT,
 role TEXT NOT NULL CHECK(role IN ('SYSTEM_ADMIN','RECORDS_MANAGER','CHANGE_APPROVER','AUDITOR','OPERATOR')),
 PRIMARY KEY(user_id, role)
) STRICT;

CREATE TABLE documents(
 id TEXT PRIMARY KEY,
 record_kind TEXT NOT NULL CHECK(record_kind IN ('electronic_transaction','internal_document','other')),
 title TEXT NOT NULL CHECK(length(trim(title)) BETWEEN 1 AND 200),
 lifecycle_status TEXT NOT NULL REFERENCES document_states(value),
 current_content_version_id TEXT REFERENCES content_versions(id) DEFERRABLE INITIALLY DEFERRED,
 current_metadata_version_id TEXT REFERENCES metadata_versions(id) DEFERRABLE INITIALLY DEFERRED,
 deadline_at TEXT NOT NULL,
 retention_until TEXT NOT NULL,
 reviewer_count INTEGER NOT NULL CHECK(reviewer_count BETWEEN 1 AND 100),
 created_by TEXT NOT NULL REFERENCES internal_users(id),
 created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL,
 row_version INTEGER NOT NULL DEFAULT 1 CHECK(row_version >= 1)
) STRICT;

CREATE TABLE content_versions(
 id TEXT PRIMARY KEY,
 document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE RESTRICT,
 version_no INTEGER NOT NULL CHECK(version_no >= 1),
 source_version_id TEXT REFERENCES content_versions(id) ON DELETE RESTRICT,
 status TEXT NOT NULL REFERENCES content_version_states(value),
 original_path TEXT NOT NULL,
 original_sha256 TEXT NOT NULL CHECK(length(original_sha256)=64),
 original_size INTEGER NOT NULL CHECK(original_size > 0 AND original_size <= 104857600),
 page_count INTEGER NOT NULL CHECK(page_count BETWEEN 1 AND 1000),
 signed_path TEXT,
 signed_sha256 TEXT CHECK(signed_sha256 IS NULL OR length(signed_sha256)=64),
 metadata_snapshot_sha256 TEXT NOT NULL CHECK(length(metadata_snapshot_sha256)=64),
 created_at TEXT NOT NULL,
 signed_at TEXT,
 row_version INTEGER NOT NULL DEFAULT 1 CHECK(row_version >= 1),
 UNIQUE(document_id, version_no)
) STRICT;

CREATE TABLE metadata_versions(
 id TEXT PRIMARY KEY,
 document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE RESTRICT,
 version_no INTEGER NOT NULL CHECK(version_no >= 1),
 source_version_id TEXT REFERENCES metadata_versions(id) ON DELETE RESTRICT,
 transaction_date TEXT,
 amount_minor INTEGER,
 currency TEXT CHECK(currency IS NULL OR length(currency)=3),
 counterparty TEXT,
 counterparty_normalized TEXT,
 document_type TEXT,
 direction TEXT CHECK(direction IS NULL OR direction IN ('received','issued')),
 slip_number TEXT,
 metadata_json TEXT NOT NULL CHECK(json_valid(metadata_json)),
 metadata_sha256 TEXT NOT NULL CHECK(length(metadata_sha256)=64),
 created_at TEXT NOT NULL,
 row_version INTEGER NOT NULL DEFAULT 1 CHECK(row_version >= 1),
 UNIQUE(document_id, version_no),
 CHECK((transaction_date IS NULL AND amount_minor IS NULL AND currency IS NULL AND counterparty IS NULL)
       OR (transaction_date IS NOT NULL AND amount_minor IS NOT NULL AND currency IS NOT NULL AND counterparty IS NOT NULL))
) STRICT;

CREATE TABLE reviewer_slots(
 id TEXT PRIMARY KEY,
 content_version_id TEXT NOT NULL REFERENCES content_versions(id) ON DELETE RESTRICT,
 slot_no INTEGER NOT NULL CHECK(slot_no BETWEEN 1 AND 100),
 token_digest TEXT NOT NULL CHECK(length(token_digest)=64),
 access_code_hash TEXT NOT NULL,
 bound_name_normalized TEXT,
 name_bound_at TEXT,
 credential_version INTEGER NOT NULL DEFAULT 1 CHECK(credential_version >= 1),
 ok_at TEXT,
 last_login_at TEXT,
 last_viewed_at TEXT,
 revoked_at TEXT,
 row_version INTEGER NOT NULL DEFAULT 1 CHECK(row_version >= 1),
 UNIQUE(content_version_id, slot_no),
 UNIQUE(token_digest)
) STRICT;

CREATE TABLE review_decisions(
 id TEXT PRIMARY KEY,
 reviewer_slot_id TEXT NOT NULL REFERENCES reviewer_slots(id) ON DELETE RESTRICT,
 content_version_id TEXT NOT NULL REFERENCES content_versions(id) ON DELETE RESTRICT,
 decision TEXT NOT NULL CHECK(decision IN ('ok','revoked')),
 decided_at TEXT NOT NULL,
 actor_ip TEXT NOT NULL,
 user_agent_sha256 TEXT NOT NULL CHECK(length(user_agent_sha256)=64)
) STRICT;

CREATE TABLE signing_jobs(
 id TEXT PRIMARY KEY,
 content_version_id TEXT NOT NULL UNIQUE REFERENCES content_versions(id) ON DELETE RESTRICT,
 state TEXT NOT NULL REFERENCES signing_job_states(value),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
 lease_owner TEXT,
 lease_expires_at TEXT,
 heartbeat_at TEXT,
 error_code TEXT,
 created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL,
 row_version INTEGER NOT NULL DEFAULT 1 CHECK(row_version >= 1)
) STRICT;

CREATE TABLE signatures(
 id TEXT PRIMARY KEY,
 content_version_id TEXT NOT NULL UNIQUE REFERENCES content_versions(id) ON DELETE RESTRICT,
 signing_job_id TEXT NOT NULL UNIQUE REFERENCES signing_jobs(id) ON DELETE RESTRICT,
 trust_mode TEXT NOT NULL CHECK(trust_mode IN ('SELF_SIGNED_ACROBAT_COMPAT','EXTERNAL_PKCS12_AATL_READY')),
 pades_profile TEXT NOT NULL CHECK(pades_profile IN ('B-B','B-T','B-LT','B-LTA')),
 subject_dn TEXT NOT NULL,
 issuer_dn TEXT NOT NULL,
 serial_hex TEXT NOT NULL,
 certificate_fingerprint_sha256 TEXT NOT NULL CHECK(length(certificate_fingerprint_sha256)=64),
 digest_algorithm TEXT NOT NULL CHECK(digest_algorithm='sha256'),
 validation_result TEXT NOT NULL CHECK(validation_result IN ('valid','invalid','indeterminate')),
 tsa_used INTEGER NOT NULL CHECK(tsa_used IN (0,1)),
 ltv_enabled INTEGER NOT NULL CHECK(ltv_enabled IN (0,1)),
 created_at TEXT NOT NULL
) STRICT;

CREATE TABLE change_requests(
 id TEXT PRIMARY KEY,
 document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE RESTRICT,
 request_type TEXT NOT NULL CHECK(request_type IN ('content_correction','metadata_correction','logical_delete','restore','physical_purge')),
 state TEXT NOT NULL REFERENCES change_request_states(value),
 requested_by TEXT NOT NULL REFERENCES internal_users(id) ON DELETE RESTRICT,
 reason TEXT NOT NULL CHECK(length(trim(reason)) >= 10),
 expected_document_row_version INTEGER NOT NULL CHECK(expected_document_row_version >= 1),
 before_content_version_id TEXT REFERENCES content_versions(id) ON DELETE RESTRICT,
 before_metadata_version_id TEXT REFERENCES metadata_versions(id) ON DELETE RESTRICT,
 result_content_version_id TEXT REFERENCES content_versions(id) ON DELETE RESTRICT,
 result_metadata_version_id TEXT REFERENCES metadata_versions(id) ON DELETE RESTRICT,
 before_snapshot_sha256 TEXT NOT NULL CHECK(before_snapshot_sha256 GLOB '[0-9a-f]*' AND length(before_snapshot_sha256)=64),
 proposed_snapshot_sha256 TEXT CHECK(proposed_snapshot_sha256 IS NULL OR (proposed_snapshot_sha256 GLOB '[0-9a-f]*' AND length(proposed_snapshot_sha256)=64)),
 result_snapshot_sha256 TEXT CHECK(result_snapshot_sha256 IS NULL OR (result_snapshot_sha256 GLOB '[0-9a-f]*' AND length(result_snapshot_sha256)=64)),
 proposed_metadata_json TEXT CHECK(proposed_metadata_json IS NULL OR json_valid(proposed_metadata_json)),
 created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL,
 completed_at TEXT,
 row_version INTEGER NOT NULL DEFAULT 1 CHECK(row_version >= 1),
 CHECK(state<>'completed' OR (result_snapshot_sha256 IS NOT NULL AND completed_at IS NOT NULL)),
 CHECK(request_type='content_correction' OR proposed_snapshot_sha256 IS NOT NULL)
) STRICT;
CREATE UNIQUE INDEX uq_change_request_active_document
 ON change_requests(document_id)
 WHERE state IN ('submitted','under_review','approved','executing');

CREATE TABLE correction_payloads(
 id TEXT PRIMARY KEY,
 change_request_id TEXT NOT NULL UNIQUE REFERENCES change_requests(id) ON DELETE RESTRICT,
 staging_path TEXT NOT NULL,
 sha256 TEXT NOT NULL CHECK(length(sha256)=64),
 byte_size INTEGER NOT NULL CHECK(byte_size > 0 AND byte_size <= 104857600),
 page_count INTEGER NOT NULL CHECK(page_count BETWEEN 1 AND 1000),
 uploaded_by TEXT NOT NULL REFERENCES internal_users(id) ON DELETE RESTRICT,
 uploaded_at TEXT NOT NULL
) STRICT;

CREATE TABLE change_request_actions(
 id TEXT PRIMARY KEY,
 change_request_id TEXT NOT NULL REFERENCES change_requests(id) ON DELETE RESTRICT,
 actor_user_id TEXT NOT NULL REFERENCES internal_users(id) ON DELETE RESTRICT,
 action_type TEXT NOT NULL CHECK(action_type IN ('submit','start_review','approve','reject','cancel','execute','complete','fail')),
 reason TEXT NOT NULL CHECK(length(trim(reason)) >= 3),
 action_at TEXT NOT NULL,
 UNIQUE(change_request_id, action_type, actor_user_id)
) STRICT;

CREATE TABLE legal_hold_events(
 id TEXT PRIMARY KEY,
 hold_id TEXT NOT NULL,
 document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE RESTRICT,
 event_type TEXT NOT NULL CHECK(event_type IN ('place','release')),
 reason TEXT NOT NULL CHECK(length(trim(reason)) >= 10),
 actor_user_id TEXT NOT NULL REFERENCES internal_users(id) ON DELETE RESTRICT,
 event_at TEXT NOT NULL,
 UNIQUE(hold_id,event_type)
) STRICT;

CREATE TABLE policy_documents(
 id TEXT PRIMARY KEY,
 policy_code TEXT NOT NULL,
 version TEXT NOT NULL,
 docx_path TEXT NOT NULL,
 pdf_path TEXT NOT NULL,
 docx_sha256 TEXT NOT NULL CHECK(length(docx_sha256)=64),
 pdf_sha256 TEXT NOT NULL CHECK(length(pdf_sha256)=64),
 approved_by TEXT NOT NULL REFERENCES internal_users(id) ON DELETE RESTRICT,
 approved_at TEXT NOT NULL,
 effective_at TEXT NOT NULL,
 created_at TEXT NOT NULL,
 UNIQUE(policy_code, version)
) STRICT;
CREATE TABLE active_policies(
 policy_code TEXT PRIMARY KEY,
 policy_id TEXT NOT NULL UNIQUE REFERENCES policy_documents(id) ON DELETE RESTRICT,
 activated_by TEXT NOT NULL REFERENCES internal_users(id) ON DELETE RESTRICT,
 activated_at TEXT NOT NULL
) STRICT;
CREATE TABLE policy_activation_events(
 id TEXT PRIMARY KEY,
 policy_code TEXT NOT NULL,
 policy_id TEXT NOT NULL REFERENCES policy_documents(id) ON DELETE RESTRICT,
 event_type TEXT NOT NULL CHECK(event_type IN ('activate','deactivate')),
 actor_user_id TEXT NOT NULL REFERENCES internal_users(id) ON DELETE RESTRICT,
 event_at TEXT NOT NULL
) STRICT;

CREATE TABLE audit_key_registry(
 key_id TEXT PRIMARY KEY CHECK(key_id GLOB 'audit-[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]-[0-9][0-9][0-9]' AND length(key_id)=18),
 label TEXT NOT NULL CHECK(length(trim(label))>=1),
 algorithm TEXT NOT NULL DEFAULT 'HMAC-SHA-256' CHECK(algorithm='HMAC-SHA-256'),
 key_bytes INTEGER NOT NULL DEFAULT 32 CHECK(key_bytes=32),
 key_fingerprint_sha256 TEXT NOT NULL CHECK(key_fingerprint_sha256 GLOB '[0-9a-f]*' AND length(key_fingerprint_sha256)=64),
 active_from TEXT NOT NULL,
 retired_at TEXT CHECK(retired_at IS NULL OR retired_at>active_from)
) STRICT;
CREATE UNIQUE INDEX uq_audit_key_active ON audit_key_registry((1)) WHERE retired_at IS NULL;

CREATE TABLE audit_segments(
 id TEXT PRIMARY KEY,
 segment_date TEXT NOT NULL,
 segment_sequence INTEGER NOT NULL CHECK(segment_sequence >= 1),
 key_id TEXT NOT NULL REFERENCES audit_key_registry(key_id) ON DELETE RESTRICT,
 previous_segment_hmac TEXT NOT NULL CHECK(previous_segment_hmac GLOB '[0-9a-f]*' AND length(previous_segment_hmac)=64),
 first_event_id TEXT,
 last_event_id TEXT,
 event_count INTEGER NOT NULL DEFAULT 0 CHECK(event_count>=0),
 chain_head_hmac TEXT CHECK(chain_head_hmac IS NULL OR (chain_head_hmac GLOB '[0-9a-f]*' AND length(chain_head_hmac)=64)),
 created_at TEXT NOT NULL,
 sealed_at TEXT,
 UNIQUE(segment_date,segment_sequence),
 CHECK((event_count=0 AND first_event_id IS NULL AND last_event_id IS NULL AND chain_head_hmac IS NULL) OR
       (event_count>0 AND first_event_id IS NOT NULL AND last_event_id IS NOT NULL AND chain_head_hmac IS NOT NULL)),
 CHECK(sealed_at IS NULL OR event_count>0)
) STRICT;
CREATE UNIQUE INDEX uq_audit_segment_date_sequence ON audit_segments(segment_date,segment_sequence);

CREATE TABLE audit_events(
 id TEXT PRIMARY KEY,
 segment_id TEXT NOT NULL REFERENCES audit_segments(id) ON DELETE RESTRICT,
 event_sequence INTEGER NOT NULL CHECK(event_sequence>=1),
 event_type TEXT NOT NULL,
 actor_type TEXT NOT NULL CHECK(actor_type IN ('internal_user','reviewer','system')),
 actor_id TEXT,
 document_id TEXT REFERENCES documents(id) ON DELETE RESTRICT,
 content_version_id TEXT REFERENCES content_versions(id) ON DELETE RESTRICT,
 payload_json TEXT NOT NULL CHECK(json_valid(payload_json)),
 payload_sha256 TEXT NOT NULL CHECK(payload_sha256 GLOB '[0-9a-f]*' AND length(payload_sha256)=64),
 previous_hmac TEXT NOT NULL CHECK(previous_hmac GLOB '[0-9a-f]*' AND length(previous_hmac)=64),
 event_hmac TEXT NOT NULL CHECK(event_hmac GLOB '[0-9a-f]*' AND length(event_hmac)=64),
 occurred_at TEXT NOT NULL,
 UNIQUE(segment_id,event_sequence)
) STRICT;

CREATE UNIQUE INDEX uq_audit_event_sequence ON audit_events(segment_id,event_sequence);

CREATE TABLE integrity_checks(
 id TEXT PRIMARY KEY,
 artifact_type TEXT NOT NULL REFERENCES artifact_types(value),
 owner_type TEXT NOT NULL,
 owner_id TEXT NOT NULL,
 path TEXT NOT NULL,
 expected_sha256 TEXT NOT NULL CHECK(expected_sha256 GLOB '[0-9a-f]*' AND length(expected_sha256)=64),
 actual_sha256 TEXT CHECK(actual_sha256 IS NULL OR (actual_sha256 GLOB '[0-9a-f]*' AND length(actual_sha256)=64)),
 outcome TEXT NOT NULL CHECK(outcome IN ('match','mismatch','missing','error')),
 checked_by TEXT NOT NULL,
 checked_at TEXT NOT NULL,
 details_json TEXT NOT NULL CHECK(json_valid(details_json)),
 CHECK((outcome IN ('match','mismatch') AND actual_sha256 IS NOT NULL) OR
       (outcome IN ('missing','error') AND actual_sha256 IS NULL)),
 CHECK(outcome<>'match' OR actual_sha256=expected_sha256),
 CHECK(outcome<>'mismatch' OR actual_sha256<>expected_sha256)
) STRICT;

CREATE TABLE export_jobs(
 id TEXT PRIMARY KEY,
 requested_by TEXT NOT NULL REFERENCES internal_users(id) ON DELETE RESTRICT,
 state TEXT NOT NULL REFERENCES export_job_states(value),
 export_kind TEXT NOT NULL CHECK(export_kind IN ('search_csv','search_json','search_pdf','change_history','integrity_report','evidence_zip')),
 query_snapshot_json TEXT NOT NULL CHECK(json_valid(query_snapshot_json)),
 query_sha256 TEXT NOT NULL CHECK(query_sha256 GLOB '[0-9a-f]*' AND length(query_sha256)=64),
 attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
 lease_owner TEXT,
 lease_expires_at TEXT,
 heartbeat_at TEXT,
 error_code TEXT,
 expires_at TEXT NOT NULL,
 created_at TEXT NOT NULL,
 updated_at TEXT NOT NULL,
 row_version INTEGER NOT NULL DEFAULT 1 CHECK(row_version >= 1),
 CHECK((state='running' AND lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL AND heartbeat_at IS NOT NULL) OR state<>'running')
) STRICT;
CREATE TABLE export_artifacts(
 id TEXT PRIMARY KEY,
 export_job_id TEXT NOT NULL REFERENCES export_jobs(id) ON DELETE RESTRICT,
 artifact_type TEXT NOT NULL REFERENCES artifact_types(value),
 path TEXT NOT NULL,
 sha256 TEXT NOT NULL CHECK(length(sha256)=64),
 byte_size INTEGER NOT NULL CHECK(byte_size >= 0),
 created_at TEXT NOT NULL,
 UNIQUE(export_job_id,artifact_type)
) STRICT;
CREATE TABLE artifact_registry(
 id TEXT PRIMARY KEY,
 artifact_type TEXT NOT NULL REFERENCES artifact_types(value),
 owner_type TEXT NOT NULL,
 owner_id TEXT NOT NULL,
 path TEXT NOT NULL UNIQUE,
 sha256 TEXT NOT NULL CHECK(length(sha256)=64),
 byte_size INTEGER NOT NULL CHECK(byte_size >= 0),
 registered_at TEXT NOT NULL
) STRICT;

CREATE TABLE sessions(
 id TEXT PRIMARY KEY,
 subject_type TEXT NOT NULL CHECK(subject_type IN ('internal_user','reviewer')),
 subject_id TEXT NOT NULL,
 session_digest TEXT NOT NULL UNIQUE CHECK(length(session_digest)=64),
 csrf_digest TEXT NOT NULL CHECK(length(csrf_digest)=64),
 created_at TEXT NOT NULL,
 expires_at TEXT NOT NULL,
 absolute_expires_at TEXT NOT NULL,
 revoked_at TEXT
) STRICT;
CREATE TABLE password_history(
 id TEXT PRIMARY KEY,
 user_id TEXT NOT NULL REFERENCES internal_users(id) ON DELETE RESTRICT,
 password_hash TEXT NOT NULL,
 created_at TEXT NOT NULL
) STRICT;
CREATE TABLE bootstrap_state(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 completed_at TEXT NOT NULL,
 administrator_user_id TEXT NOT NULL REFERENCES internal_users(id) ON DELETE RESTRICT
) STRICT;
CREATE TABLE system_settings(
 key TEXT PRIMARY KEY,
 value_json TEXT NOT NULL CHECK(json_valid(value_json)),
 updated_at TEXT NOT NULL,
 row_version INTEGER NOT NULL DEFAULT 1 CHECK(row_version >= 1)
) STRICT;

-- Same-document pointer integrity. Deferred foreign keys provide existence checks; triggers provide aggregate ownership checks.
CREATE TRIGGER trg_documents_current_content_same_document_insert
BEFORE INSERT ON documents
WHEN NEW.current_content_version_id IS NOT NULL
BEGIN
 SELECT CASE WHEN NOT EXISTS(
   SELECT 1 FROM content_versions v WHERE v.id=NEW.current_content_version_id AND v.document_id=NEW.id
 ) THEN RAISE(ABORT,'current_content_version_wrong_document') END;
END;
CREATE TRIGGER trg_documents_current_metadata_same_document_insert
BEFORE INSERT ON documents
WHEN NEW.current_metadata_version_id IS NOT NULL
BEGIN
 SELECT CASE WHEN NOT EXISTS(
   SELECT 1 FROM metadata_versions v WHERE v.id=NEW.current_metadata_version_id AND v.document_id=NEW.id
 ) THEN RAISE(ABORT,'current_metadata_version_wrong_document') END;
END;
CREATE TRIGGER trg_documents_current_content_same_document
BEFORE UPDATE OF current_content_version_id ON documents
WHEN NEW.current_content_version_id IS NOT NULL
BEGIN
 SELECT CASE WHEN NOT EXISTS(
   SELECT 1 FROM content_versions v WHERE v.id=NEW.current_content_version_id AND v.document_id=NEW.id
 ) THEN RAISE(ABORT,'current_content_version_wrong_document') END;
END;
CREATE TRIGGER trg_documents_current_metadata_same_document
BEFORE UPDATE OF current_metadata_version_id ON documents
WHEN NEW.current_metadata_version_id IS NOT NULL
BEGIN
 SELECT CASE WHEN NOT EXISTS(
   SELECT 1 FROM metadata_versions v WHERE v.id=NEW.current_metadata_version_id AND v.document_id=NEW.id
 ) THEN RAISE(ABORT,'current_metadata_version_wrong_document') END;
END;

-- Version lineage must remain within the same document.
CREATE TRIGGER trg_content_source_same_document
BEFORE INSERT ON content_versions WHEN NEW.source_version_id IS NOT NULL
BEGIN
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM content_versions v WHERE v.id=NEW.source_version_id AND v.document_id=NEW.document_id)
 THEN RAISE(ABORT,'content_source_wrong_document') END;
END;
CREATE TRIGGER trg_metadata_source_same_document
BEFORE INSERT ON metadata_versions WHEN NEW.source_version_id IS NOT NULL
BEGIN
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM metadata_versions v WHERE v.id=NEW.source_version_id AND v.document_id=NEW.document_id)
 THEN RAISE(ABORT,'metadata_source_wrong_document') END;
END;

-- Immutable content: original attributes and lineage can never change; signed fields may be set only once.
CREATE TRIGGER trg_content_immutable
BEFORE UPDATE ON content_versions
BEGIN
 SELECT CASE WHEN NEW.document_id<>OLD.document_id OR NEW.version_no<>OLD.version_no OR
   COALESCE(NEW.source_version_id,'')<>COALESCE(OLD.source_version_id,'') OR
   NEW.original_path<>OLD.original_path OR NEW.original_sha256<>OLD.original_sha256 OR
   NEW.original_size<>OLD.original_size OR NEW.page_count<>OLD.page_count OR
   NEW.metadata_snapshot_sha256<>OLD.metadata_snapshot_sha256 OR NEW.created_at<>OLD.created_at
 THEN RAISE(ABORT,'content_version_immutable') END;
 SELECT CASE WHEN OLD.signed_path IS NOT NULL AND COALESCE(NEW.signed_path,'')<>OLD.signed_path
 THEN RAISE(ABORT,'signed_artifact_immutable') END;
 SELECT CASE WHEN OLD.signed_sha256 IS NOT NULL AND COALESCE(NEW.signed_sha256,'')<>OLD.signed_sha256
 THEN RAISE(ABORT,'signed_hash_immutable') END;
 SELECT CASE WHEN NEW.row_version<>OLD.row_version+1 THEN RAISE(ABORT,'row_version_must_increment') END;
END;
CREATE TRIGGER trg_metadata_immutable_update BEFORE UPDATE ON metadata_versions
BEGIN SELECT RAISE(ABORT,'metadata_version_immutable'); END;
CREATE TRIGGER trg_content_no_delete BEFORE DELETE ON content_versions BEGIN SELECT RAISE(ABORT,'content_version_no_delete'); END;
CREATE TRIGGER trg_metadata_no_delete BEFORE DELETE ON metadata_versions BEGIN SELECT RAISE(ABORT,'metadata_version_no_delete'); END;

-- Document optimistic concurrency and state transitions.
CREATE TRIGGER trg_documents_row_version BEFORE UPDATE ON documents
BEGIN SELECT CASE WHEN NEW.row_version<>OLD.row_version+1 THEN RAISE(ABORT,'row_version_must_increment') END; END;
CREATE TRIGGER trg_document_state_transition BEFORE UPDATE OF lifecycle_status ON documents
WHEN NEW.lifecycle_status<>OLD.lifecycle_status
BEGIN
 SELECT CASE WHEN NOT (
  (OLD.lifecycle_status='draft' AND NEW.lifecycle_status='reviewing') OR
  (OLD.lifecycle_status='reviewing' AND NEW.lifecycle_status IN ('signing','expired','logically_deleted')) OR
  (OLD.lifecycle_status='signing' AND NEW.lifecycle_status IN ('signed','reviewing')) OR
  (OLD.lifecycle_status='signed' AND NEW.lifecycle_status IN ('expired','logically_deleted')) OR
  (OLD.lifecycle_status='expired' AND NEW.lifecycle_status IN ('logically_deleted','purged')) OR
  (OLD.lifecycle_status='logically_deleted' AND NEW.lifecycle_status IN ('reviewing','purged'))
 ) THEN RAISE(ABORT,'invalid_document_state_transition') END;
END;

CREATE TRIGGER trg_content_state_transition BEFORE UPDATE OF status ON content_versions
WHEN NEW.status<>OLD.status
BEGIN
 SELECT CASE WHEN NOT (
  (OLD.status='uploaded' AND NEW.status='reviewing') OR
  (OLD.status='reviewing' AND NEW.status IN ('approved','voided','quarantined')) OR
  (OLD.status='approved' AND NEW.status='signing') OR
  (OLD.status='signing' AND NEW.status IN ('signed','reviewing','quarantined')) OR
  (OLD.status='signed' AND NEW.status IN ('superseded','voided','quarantined'))
 ) THEN RAISE(ABORT,'invalid_content_state_transition') END;
 SELECT CASE WHEN NEW.status='signing' AND EXISTS(
   SELECT 1 FROM reviewer_slots r WHERE r.content_version_id=NEW.id AND r.ok_at IS NULL
 ) THEN RAISE(ABORT,'not_all_reviewers_ok') END;
 SELECT CASE WHEN NEW.status='signing' AND (
   SELECT COUNT(*) FROM reviewer_slots r WHERE r.content_version_id=NEW.id
 )<>(SELECT reviewer_count FROM documents d WHERE d.id=NEW.document_id)
 THEN RAISE(ABORT,'reviewer_count_mismatch') END;
END;

-- Reviewer name binds once; reset may only clear it while incrementing credential version.
CREATE TRIGGER trg_reviewer_binding BEFORE UPDATE ON reviewer_slots
BEGIN
 SELECT CASE WHEN OLD.bound_name_normalized IS NOT NULL AND NEW.bound_name_normalized IS NOT NULL
  AND NEW.bound_name_normalized<>OLD.bound_name_normalized THEN RAISE(ABORT,'reviewer_name_already_bound') END;
 SELECT CASE WHEN OLD.bound_name_normalized IS NOT NULL AND NEW.bound_name_normalized IS NULL
  AND NEW.credential_version<>OLD.credential_version+1 THEN RAISE(ABORT,'binding_clear_requires_credential_rotation') END;
 SELECT CASE WHEN OLD.bound_name_normalized IS NULL AND NEW.bound_name_normalized IS NOT NULL
  AND NEW.name_bound_at IS NULL THEN RAISE(ABORT,'name_bound_at_required') END;
 SELECT CASE WHEN NEW.row_version<>OLD.row_version+1 THEN RAISE(ABORT,'row_version_must_increment') END;
END;

-- Signing jobs and export jobs use explicit transitions and optimistic concurrency.
CREATE TRIGGER trg_signing_job_update BEFORE UPDATE ON signing_jobs
BEGIN
 SELECT CASE WHEN NEW.row_version<>OLD.row_version+1 THEN RAISE(ABORT,'row_version_must_increment') END;
 SELECT CASE WHEN NEW.state<>OLD.state AND NOT (
  (OLD.state='queued' AND NEW.state IN ('running','cancelled')) OR
  (OLD.state='running' AND NEW.state IN ('succeeded','failed','queued','cancelled')) OR
  (OLD.state='failed' AND NEW.state='queued')
 ) THEN RAISE(ABORT,'invalid_signing_job_transition') END;
END;
CREATE TRIGGER trg_export_job_update BEFORE UPDATE ON export_jobs
BEGIN
 SELECT CASE WHEN NEW.row_version<>OLD.row_version+1 THEN RAISE(ABORT,'row_version_must_increment') END;
 SELECT CASE WHEN NEW.state<>OLD.state AND NOT (
  (OLD.state='queued' AND NEW.state IN ('running','failed')) OR
  (OLD.state='running' AND NEW.state IN ('succeeded','failed')) OR
  (OLD.state='succeeded' AND NEW.state='expired')
 ) THEN RAISE(ABORT,'invalid_export_job_transition') END;
END;

-- Change request target/result lineage and row version.
CREATE TRIGGER trg_change_request_versions_same_document_insert BEFORE INSERT ON change_requests
BEGIN
 SELECT CASE WHEN NEW.before_content_version_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM content_versions v WHERE v.id=NEW.before_content_version_id AND v.document_id=NEW.document_id)
  THEN RAISE(ABORT,'before_content_wrong_document') END;
 SELECT CASE WHEN NEW.before_metadata_version_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM metadata_versions v WHERE v.id=NEW.before_metadata_version_id AND v.document_id=NEW.document_id)
  THEN RAISE(ABORT,'before_metadata_wrong_document') END;
END;
CREATE TRIGGER trg_change_request_versions_same_document_update BEFORE UPDATE ON change_requests
BEGIN
 SELECT CASE WHEN NEW.document_id<>OLD.document_id OR NEW.request_type<>OLD.request_type OR NEW.requested_by<>OLD.requested_by OR
  NEW.reason<>OLD.reason OR NEW.expected_document_row_version<>OLD.expected_document_row_version OR
  COALESCE(NEW.before_content_version_id,'')<>COALESCE(OLD.before_content_version_id,'') OR
  COALESCE(NEW.before_metadata_version_id,'')<>COALESCE(OLD.before_metadata_version_id,'') OR
  NEW.before_snapshot_sha256<>OLD.before_snapshot_sha256 OR NEW.proposed_snapshot_sha256<>OLD.proposed_snapshot_sha256 OR
  COALESCE(NEW.proposed_metadata_json,'')<>COALESCE(OLD.proposed_metadata_json,'') OR NEW.created_at<>OLD.created_at
  THEN RAISE(ABORT,'change_request_identity_immutable') END;
 SELECT CASE WHEN NEW.before_content_version_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM content_versions v WHERE v.id=NEW.before_content_version_id AND v.document_id=NEW.document_id)
  THEN RAISE(ABORT,'before_content_wrong_document') END;
 SELECT CASE WHEN NEW.before_metadata_version_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM metadata_versions v WHERE v.id=NEW.before_metadata_version_id AND v.document_id=NEW.document_id)
  THEN RAISE(ABORT,'before_metadata_wrong_document') END;
 SELECT CASE WHEN NEW.result_content_version_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM content_versions v WHERE v.id=NEW.result_content_version_id AND v.document_id=NEW.document_id)
  THEN RAISE(ABORT,'result_content_wrong_document') END;
 SELECT CASE WHEN NEW.result_metadata_version_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM metadata_versions v WHERE v.id=NEW.result_metadata_version_id AND v.document_id=NEW.document_id)
  THEN RAISE(ABORT,'result_metadata_wrong_document') END;
 SELECT CASE WHEN NEW.row_version<>OLD.row_version+1 THEN RAISE(ABORT,'row_version_must_increment') END;
END;
CREATE TRIGGER trg_change_request_no_delete BEFORE DELETE ON change_requests BEGIN SELECT RAISE(ABORT,'change_request_no_delete'); END;

CREATE TRIGGER trg_change_action_append_only_update BEFORE UPDATE ON change_request_actions BEGIN SELECT RAISE(ABORT,'change_action_append_only'); END;
CREATE TRIGGER trg_change_action_append_only_delete BEFORE DELETE ON change_request_actions BEGIN SELECT RAISE(ABORT,'change_action_append_only'); END;
CREATE TRIGGER trg_change_action_authorization BEFORE INSERT ON change_request_actions
WHEN NEW.action_type IN ('approve','reject')
BEGIN
 SELECT CASE WHEN NEW.actor_user_id=(SELECT requested_by FROM change_requests WHERE id=NEW.change_request_id)
  THEN RAISE(ABORT,'self_approval_forbidden') END;
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM user_roles ur WHERE ur.user_id=NEW.actor_user_id AND ur.role='CHANGE_APPROVER')
  THEN RAISE(ABORT,'change_approver_role_required') END;
 SELECT CASE WHEN (SELECT state FROM change_requests WHERE id=NEW.change_request_id)<>'under_review'
  THEN RAISE(ABORT,'approval_action_invalid_state') END;
END;

CREATE TRIGGER trg_change_request_state_transition BEFORE UPDATE OF state ON change_requests
WHEN NEW.state<>OLD.state
BEGIN
 SELECT CASE WHEN NOT (
  (OLD.state='draft' AND NEW.state='submitted') OR
  (OLD.state='submitted' AND NEW.state IN ('under_review','rejected','cancelled')) OR
  (OLD.state='under_review' AND NEW.state IN ('approved','rejected','cancelled')) OR
  (OLD.state='approved' AND NEW.state IN ('executing','cancelled')) OR
  (OLD.state='executing' AND NEW.state IN ('completed','failed')) OR
  (OLD.state='failed' AND NEW.state='executing')
 ) THEN RAISE(ABORT,'invalid_change_request_transition') END;
 SELECT CASE WHEN NEW.state='submitted' AND (SELECT row_version FROM documents WHERE id=NEW.document_id)<>NEW.expected_document_row_version
  THEN RAISE(ABORT,'document_row_version_conflict') END;
 SELECT CASE WHEN NEW.state='submitted' AND NEW.request_type='content_correction' AND NOT EXISTS(SELECT 1 FROM correction_payloads p WHERE p.change_request_id=NEW.id)
  THEN RAISE(ABORT,'replacement_pdf_required') END;
 SELECT CASE WHEN NEW.state='submitted' AND NEW.proposed_snapshot_sha256 IS NULL THEN RAISE(ABORT,'proposed_snapshot_required') END;
 SELECT CASE WHEN NEW.state='submitted' AND NEW.request_type='metadata_correction' AND NEW.proposed_metadata_json IS NULL
  THEN RAISE(ABORT,'proposed_metadata_required') END;
 SELECT CASE WHEN NEW.state='approved' AND (
   SELECT COUNT(DISTINCT a.actor_user_id) FROM change_request_actions a WHERE a.change_request_id=NEW.id AND a.action_type='approve'
 ) < CASE WHEN NEW.request_type='physical_purge' THEN 2 ELSE 1 END
  THEN RAISE(ABORT,'approval_quorum_not_met') END;
 SELECT CASE WHEN NEW.state IN ('approved','executing') AND NEW.request_type='physical_purge' AND EXISTS(
   SELECT 1 FROM legal_hold_events p WHERE p.document_id=NEW.document_id AND p.event_type='place'
   AND NOT EXISTS(SELECT 1 FROM legal_hold_events r WHERE r.hold_id=p.hold_id AND r.event_type='release')
 ) THEN RAISE(ABORT,'active_legal_hold') END;
 SELECT CASE WHEN NEW.state='executing' AND NEW.request_type='physical_purge' AND date((SELECT retention_until FROM documents WHERE id=NEW.document_id))>date('now')
  THEN RAISE(ABORT,'retention_not_expired') END;
END;

-- Legal hold is append-only and release requires a prior place event.
CREATE TRIGGER trg_legal_hold_update BEFORE UPDATE ON legal_hold_events BEGIN SELECT RAISE(ABORT,'legal_hold_append_only'); END;
CREATE TRIGGER trg_legal_hold_delete BEFORE DELETE ON legal_hold_events BEGIN SELECT RAISE(ABORT,'legal_hold_append_only'); END;
CREATE TRIGGER trg_legal_hold_release_requires_place BEFORE INSERT ON legal_hold_events WHEN NEW.event_type='release'
BEGIN SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM legal_hold_events p WHERE p.hold_id=NEW.hold_id AND p.document_id=NEW.document_id AND p.event_type='place')
 THEN RAISE(ABORT,'legal_hold_place_missing') END; END;

-- Policy and audit/integrity history is append-only; active policy uniqueness is active_policies.PK.
CREATE TRIGGER trg_policy_document_update BEFORE UPDATE ON policy_documents BEGIN SELECT RAISE(ABORT,'policy_document_immutable'); END;
CREATE TRIGGER trg_policy_document_delete BEFORE DELETE ON policy_documents BEGIN SELECT RAISE(ABORT,'policy_document_immutable'); END;
CREATE TRIGGER trg_policy_event_update BEFORE UPDATE ON policy_activation_events BEGIN SELECT RAISE(ABORT,'policy_event_append_only'); END;
CREATE TRIGGER trg_policy_event_delete BEFORE DELETE ON policy_activation_events BEGIN SELECT RAISE(ABORT,'policy_event_append_only'); END;
-- Audit key lifecycle: identity/material metadata are immutable; only one-way retirement is allowed.
CREATE TRIGGER trg_audit_key_update BEFORE UPDATE ON audit_key_registry
BEGIN
 SELECT CASE WHEN NEW.key_id<>OLD.key_id OR NEW.label<>OLD.label OR NEW.algorithm<>OLD.algorithm OR NEW.key_bytes<>OLD.key_bytes OR NEW.key_fingerprint_sha256<>OLD.key_fingerprint_sha256 OR NEW.active_from<>OLD.active_from
  THEN RAISE(ABORT,'audit_key_immutable') END;
 SELECT CASE WHEN OLD.retired_at IS NOT NULL OR NEW.retired_at IS NULL OR NEW.retired_at<=OLD.active_from
  THEN RAISE(ABORT,'invalid_audit_key_retirement') END;
END;
CREATE TRIGGER trg_audit_key_delete BEFORE DELETE ON audit_key_registry BEGIN SELECT RAISE(ABORT,'audit_key_delete_forbidden'); END;

-- New segment must link to the immediately preceding segment head; first segment uses 64 zeroes.
CREATE TRIGGER trg_audit_segment_insert BEFORE INSERT ON audit_segments
BEGIN
 SELECT CASE WHEN NEW.event_count<>0 OR NEW.first_event_id IS NOT NULL OR NEW.last_event_id IS NOT NULL OR NEW.chain_head_hmac IS NOT NULL OR NEW.sealed_at IS NOT NULL
  THEN RAISE(ABORT,'audit_segment_must_start_empty') END;
 SELECT CASE WHEN NOT EXISTS(SELECT 1 FROM audit_segments) AND NEW.previous_segment_hmac<>printf('%064d',0)
  THEN RAISE(ABORT,'audit_genesis_mismatch') END;
 SELECT CASE WHEN EXISTS(SELECT 1 FROM audit_segments) AND (
   (SELECT sealed_at FROM audit_segments ORDER BY segment_date DESC,segment_sequence DESC LIMIT 1) IS NULL OR
   NEW.previous_segment_hmac<>(SELECT chain_head_hmac FROM audit_segments ORDER BY segment_date DESC,segment_sequence DESC LIMIT 1))
  THEN RAISE(ABORT,'audit_cross_segment_mismatch') END;
END;
CREATE TRIGGER trg_audit_segment_update BEFORE UPDATE ON audit_segments
BEGIN
 SELECT CASE WHEN OLD.sealed_at IS NOT NULL THEN RAISE(ABORT,'audit_segment_sealed') END;
 SELECT CASE WHEN NEW.id<>OLD.id OR NEW.segment_date<>OLD.segment_date OR NEW.segment_sequence<>OLD.segment_sequence OR NEW.key_id<>OLD.key_id OR NEW.previous_segment_hmac<>OLD.previous_segment_hmac OR NEW.created_at<>OLD.created_at
  THEN RAISE(ABORT,'audit_segment_identity_immutable') END;
 SELECT CASE WHEN NEW.event_count<>(SELECT COUNT(*) FROM audit_events WHERE segment_id=OLD.id)
  THEN RAISE(ABORT,'audit_segment_count_mismatch') END;
 SELECT CASE WHEN NEW.event_count>0 AND (
  NEW.first_event_id<>(SELECT id FROM audit_events WHERE segment_id=OLD.id ORDER BY event_sequence ASC LIMIT 1) OR
  NEW.last_event_id<>(SELECT id FROM audit_events WHERE segment_id=OLD.id ORDER BY event_sequence DESC LIMIT 1) OR
  NEW.chain_head_hmac<>(SELECT event_hmac FROM audit_events WHERE segment_id=OLD.id ORDER BY event_sequence DESC LIMIT 1))
  THEN RAISE(ABORT,'audit_segment_head_mismatch') END;
 SELECT CASE WHEN NEW.sealed_at IS NOT NULL AND NEW.event_count=0 THEN RAISE(ABORT,'empty_audit_segment') END;
END;
CREATE TRIGGER trg_audit_segment_delete BEFORE DELETE ON audit_segments BEGIN SELECT RAISE(ABORT,'audit_segment_delete_forbidden'); END;

CREATE TRIGGER trg_audit_event_insert BEFORE INSERT ON audit_events
BEGIN
 SELECT CASE WHEN (SELECT sealed_at FROM audit_segments WHERE id=NEW.segment_id) IS NOT NULL THEN RAISE(ABORT,'audit_segment_sealed') END;
 SELECT CASE WHEN NEW.event_sequence<>(SELECT event_count+1 FROM audit_segments WHERE id=NEW.segment_id) THEN RAISE(ABORT,'audit_sequence_gap') END;
 SELECT CASE WHEN NEW.previous_hmac<>CASE WHEN NEW.event_sequence=1
   THEN (SELECT previous_segment_hmac FROM audit_segments WHERE id=NEW.segment_id)
   ELSE (SELECT event_hmac FROM audit_events WHERE segment_id=NEW.segment_id AND event_sequence=NEW.event_sequence-1) END
  THEN RAISE(ABORT,'audit_previous_hmac_mismatch') END;
END;
CREATE TRIGGER trg_audit_event_after_insert AFTER INSERT ON audit_events
BEGIN
 UPDATE audit_segments SET
  first_event_id=CASE WHEN event_count=0 THEN NEW.id ELSE first_event_id END,
  last_event_id=NEW.id,
  event_count=event_count+1,
  chain_head_hmac=NEW.event_hmac
 WHERE id=NEW.segment_id;
END;
CREATE TRIGGER trg_audit_event_update BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT,'audit_event_append_only'); END;
CREATE TRIGGER trg_audit_event_delete BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT,'audit_event_append_only'); END;
CREATE TRIGGER trg_integrity_update BEFORE UPDATE ON integrity_checks BEGIN SELECT RAISE(ABORT,'integrity_check_append_only'); END;
CREATE TRIGGER trg_integrity_delete BEFORE DELETE ON integrity_checks BEGIN SELECT RAISE(ABORT,'integrity_check_append_only'); END;
CREATE TRIGGER trg_internal_user_row_version BEFORE UPDATE ON internal_users
BEGIN SELECT CASE WHEN NEW.row_version<>OLD.row_version+1 THEN RAISE(ABORT,'row_version_must_increment') END; END;
CREATE TRIGGER trg_system_setting_row_version BEFORE UPDATE ON system_settings
BEGIN SELECT CASE WHEN NEW.row_version<>OLD.row_version+1 THEN RAISE(ABORT,'row_version_must_increment') END; END;
CREATE TRIGGER trg_artifact_update BEFORE UPDATE ON artifact_registry BEGIN SELECT RAISE(ABORT,'artifact_registry_append_only'); END;
CREATE TRIGGER trg_artifact_delete BEFORE DELETE ON artifact_registry BEGIN SELECT RAISE(ABORT,'artifact_registry_append_only'); END;

-- Expiring anonymous access to the current signed PDF. Only the domain-
-- separated token digest is durable; the raw URL credential is returned once.
CREATE TABLE public_share_links(
 id TEXT PRIMARY KEY,
 document_id TEXT NOT NULL REFERENCES documents(id) ON DELETE RESTRICT,
 content_version_id TEXT NOT NULL REFERENCES content_versions(id) ON DELETE RESTRICT,
 token_digest TEXT NOT NULL UNIQUE CHECK(token_digest GLOB '[0-9a-f]*' AND length(token_digest)=64),
 expires_at TEXT NOT NULL,
 created_by TEXT NOT NULL REFERENCES internal_users(id) ON DELETE RESTRICT,
 created_at TEXT NOT NULL,
 revoked_at TEXT,
 revoked_by TEXT REFERENCES internal_users(id) ON DELETE RESTRICT,
 row_version INTEGER NOT NULL DEFAULT 1 CHECK(row_version >= 1),
 CHECK(expires_at > created_at),
 CHECK((revoked_at IS NULL AND revoked_by IS NULL) OR (revoked_at IS NOT NULL AND revoked_by IS NOT NULL))
) STRICT;
CREATE INDEX ix_public_share_links_document_created ON public_share_links(document_id,created_at DESC,id);
CREATE TRIGGER trg_public_share_insert_signed BEFORE INSERT ON public_share_links
BEGIN
 SELECT CASE WHEN NOT EXISTS(
   SELECT 1 FROM documents d JOIN content_versions v ON v.id=NEW.content_version_id AND v.document_id=d.id
   WHERE d.id=NEW.document_id AND d.current_content_version_id=NEW.content_version_id
     AND d.lifecycle_status='signed' AND v.status='signed'
     AND v.signed_path IS NOT NULL AND v.signed_sha256 IS NOT NULL
 ) THEN RAISE(ABORT,'public_share_requires_current_signed_document') END;
END;
CREATE TRIGGER trg_public_share_update BEFORE UPDATE ON public_share_links
BEGIN
 SELECT CASE WHEN NEW.id<>OLD.id OR NEW.document_id<>OLD.document_id OR
   NEW.content_version_id<>OLD.content_version_id OR NEW.token_digest<>OLD.token_digest OR
   NEW.expires_at<>OLD.expires_at OR NEW.created_by<>OLD.created_by OR NEW.created_at<>OLD.created_at
   THEN RAISE(ABORT,'public_share_identity_immutable') END;
 SELECT CASE WHEN OLD.revoked_at IS NOT NULL THEN RAISE(ABORT,'public_share_already_revoked') END;
 SELECT CASE WHEN NEW.revoked_at IS NULL OR NEW.revoked_by IS NULL THEN RAISE(ABORT,'public_share_revocation_required') END;
 SELECT CASE WHEN NEW.row_version<>OLD.row_version+1 THEN RAISE(ABORT,'row_version_must_increment') END;
END;
CREATE TRIGGER trg_public_share_no_delete BEFORE DELETE ON public_share_links
BEGIN SELECT RAISE(ABORT,'public_share_no_delete'); END;
