-- Station client-certificate renewal (oceanmail-server #24, ADR-023 point 1).
-- A renewed certificate records the certificate it replaces. The old one stays
-- usable until the Station first connects with the new one (then it is
-- revoked), or until it expires, whichever comes first.

ALTER TABLE station_certificates
    ADD COLUMN renewed_from BYTEA REFERENCES station_certificates (sha256);
CREATE INDEX station_certificates_renewed_from ON station_certificates (renewed_from)
    WHERE renewed_from IS NOT NULL;
