-- Sign-out handles (openspec change app-sign-out, G69): the hash of the value an application holds to
-- end this one session on its own sign-out. Written when the wallet first asks for the session's handle,
-- so it is NULL for a session no application asked about, and for one older than this release until then.
--
-- The handle is derived from the session token by a one-way hash, and only the handle's own hash is
-- stored: neither the column nor the handle gives the token.

ALTER TABLE sessions ADD COLUMN sign_out_hash text;
CREATE UNIQUE INDEX sessions_sign_out_hash_idx ON sessions (sign_out_hash) WHERE sign_out_hash IS NOT NULL;
