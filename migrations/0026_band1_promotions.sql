-- Band 1 promotions the Wharf signed (server #171), so `promotion withdraw`
-- can sign a withdrawal with the same item, scope and `expires_at` as the
-- promotion it cancels (BAND1_PROMOTION.md, "The Wharf's duty"). No record
-- bytes are kept. Lab only, like the directory key that signs them.

CREATE TABLE band1_promotions (
    promotion_id UUID PRIMARY KEY,
    item_id      TEXT NOT NULL CHECK (item_id ~ '^[0-9a-f]{32}$'),
    item_size    BIGINT NOT NULL CHECK (item_size > 0),
    grid         BOOLEAN NOT NULL,
    call_signs   TEXT[] NOT NULL,
    issued_at    TIMESTAMPTZ NOT NULL,
    expires_at   TIMESTAMPTZ NOT NULL,
    operator     TEXT NOT NULL,
    withdrawn_at TIMESTAMPTZ,
    withdrawn_by TEXT,
    CHECK (expires_at > issued_at),
    -- The scope is the Grid or a non-empty list, never both.
    CHECK (grid = (cardinality(call_signs) = 0)),
    CHECK ((withdrawn_at IS NULL) = (withdrawn_by IS NULL))
);
