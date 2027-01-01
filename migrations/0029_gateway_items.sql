-- Mail that Stations pushed (gateway API 0.1, PROPOSED, docs/GATEWAY_API.md
-- section 5.2, server #178). Lab only. See src/gateway/items.rs.
--
-- One row for each item the Wharf gave a receipt for, so that the same item
-- gets the same receipt and is never sent twice. The mail itself is in
-- `outbound_messages`, and its row there is deleted some time after it was
-- sent; this one stays.
CREATE TABLE gateway_items (
    item_id        BYTEA PRIMARY KEY CHECK (length(item_id) = 16),
    -- The Station that signed it, which need not be the one that pushed it.
    station_id     UUID NOT NULL REFERENCES stations (id),
    account_id     UUID NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
    msg_id         TEXT NOT NULL,
    -- Over the recipients and the message as queued. A Station that lost its
    -- item seals the same message again, and that is another item.
    message_sha256 BYTEA NOT NULL CHECK (length(message_sha256) = 32),
    outbound_id    UUID REFERENCES outbound_messages (id) ON DELETE SET NULL,
    -- The sealed receipt, as first given.
    receipt        BYTEA NOT NULL,
    stored_at      TIMESTAMPTZ NOT NULL
);
CREATE INDEX gateway_items_message ON gateway_items (account_id, msg_id);
CREATE INDEX gateway_items_outbound ON gateway_items (outbound_id);
