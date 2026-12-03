-- Member invites: security level 1 for adding a passkey (openspec member-invites, PS-3).
--
-- A tenant a platform admin opts in lets a wallet's admin invite a member who is not online at the
-- same time. An invite is a pending addition of kind 'invite': bound to the admin's session like a
-- level-0 slot, reached by a 256-bit token (stored only as its hash) instead of a claim code, and
-- carrying a display-only label. The member's passkey stays inert until the admin's on-chain
-- approval, exactly as for a second device.

-- Off for every tenant until a platform admin turns it on.
ALTER TABLE tenants ADD COLUMN member_invites jsonb NOT NULL DEFAULT '{"enabled": false}';

ALTER TABLE pending_additions
	ADD COLUMN kind text NOT NULL DEFAULT 'device' CHECK (kind IN ('device', 'invite')),
	ADD COLUMN label text,
	ADD COLUMN invite_token_hash text UNIQUE;

-- An invite has no claim code; a device slot has no token. Exactly one of the two.
ALTER TABLE pending_additions ALTER COLUMN claim_code DROP NOT NULL;
ALTER TABLE pending_additions ADD CONSTRAINT pending_additions_route_check
	CHECK ((claim_code IS NULL) <> (invite_token_hash IS NULL));
