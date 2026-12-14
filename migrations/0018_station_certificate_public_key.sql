-- Station certificate renewal must use a new key pair (oceanmail-server #59).
-- Each Station certificate records the SHA-256 of its subjectPublicKey bits
-- (the key itself, without the AlgorithmIdentifier), set at registration
-- approval and at renewal. Renewal refuses a CSR for the same key as the
-- current certificate.
--
-- Certificates issued before this migration have no hash: the Server never
-- stored a renewed certificate's bytes, so it cannot be filled in here. A
-- renewal from such a certificate is allowed as before, and the certificate
-- it issues carries the hash, so the next renewal is checked.
--
-- 0018, not 0017: oceanmail-server #51's branch already uses 0017.

ALTER TABLE station_certificates
    ADD COLUMN public_key_sha256 BYTEA CHECK (length(public_key_sha256) = 32);
