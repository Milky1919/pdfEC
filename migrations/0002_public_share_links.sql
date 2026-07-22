-- Additive migration for anonymous, expiring access to signed PDF artifacts.
-- The public token itself is never persisted; only its domain-separated HMAC
-- digest is stored. Every statement is idempotent for concurrent service start.

CREATE TABLE IF NOT EXISTS public_share_links(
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

CREATE INDEX IF NOT EXISTS ix_public_share_links_document_created
 ON public_share_links(document_id,created_at DESC,id);

CREATE TRIGGER IF NOT EXISTS trg_public_share_insert_signed
BEFORE INSERT ON public_share_links
BEGIN
 SELECT CASE WHEN NOT EXISTS(
   SELECT 1
   FROM documents d
   JOIN content_versions v ON v.id=NEW.content_version_id AND v.document_id=d.id
   WHERE d.id=NEW.document_id
     AND d.current_content_version_id=NEW.content_version_id
     AND d.lifecycle_status='signed'
     AND v.status='signed'
     AND v.signed_path IS NOT NULL
     AND v.signed_sha256 IS NOT NULL
 ) THEN RAISE(ABORT,'public_share_requires_current_signed_document') END;
END;

CREATE TRIGGER IF NOT EXISTS trg_public_share_update
BEFORE UPDATE ON public_share_links
BEGIN
 SELECT CASE WHEN NEW.id<>OLD.id OR NEW.document_id<>OLD.document_id OR
   NEW.content_version_id<>OLD.content_version_id OR NEW.token_digest<>OLD.token_digest OR
   NEW.expires_at<>OLD.expires_at OR NEW.created_by<>OLD.created_by OR NEW.created_at<>OLD.created_at
   THEN RAISE(ABORT,'public_share_identity_immutable') END;
 SELECT CASE WHEN OLD.revoked_at IS NOT NULL THEN RAISE(ABORT,'public_share_already_revoked') END;
 SELECT CASE WHEN NEW.revoked_at IS NULL OR NEW.revoked_by IS NULL
   THEN RAISE(ABORT,'public_share_revocation_required') END;
 SELECT CASE WHEN NEW.row_version<>OLD.row_version+1 THEN RAISE(ABORT,'row_version_must_increment') END;
END;

CREATE TRIGGER IF NOT EXISTS trg_public_share_no_delete
BEFORE DELETE ON public_share_links
BEGIN
 SELECT RAISE(ABORT,'public_share_no_delete');
END;
