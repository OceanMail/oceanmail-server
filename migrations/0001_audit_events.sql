-- Append-only, non-content audit log shared by all Server domains.
-- Rows record that something happened (who/what/when), never message content
-- or credentials. See docs/ARCHITECTURE.md, "Audit events".
CREATE TABLE audit_events (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    domain      TEXT NOT NULL CHECK (domain ~ '^[a-z][a-z0-9_]{0,31}$'),
    action      TEXT NOT NULL CHECK (action ~ '^[a-z][a-z0-9_.]{0,63}$'),
    subject     TEXT,
    detail      JSONB NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX audit_events_domain_time ON audit_events (domain, occurred_at);

-- Audit rows are never edited or deleted by the application.
CREATE FUNCTION audit_events_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$;

CREATE TRIGGER audit_events_no_update_delete
    BEFORE UPDATE OR DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();
