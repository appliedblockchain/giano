-- Wallet imports: bringing an existing, already-deployed Giano-compatible account (such as a
-- first-generation Giano account upgraded in place to Next Gen) under a tenant's management with a new
-- wallet-origin passkey. See openspec/changes/import-upgraded-legacy-wallets.
--
-- A slot is opened by the TENANT'S BACKEND (its admin key) for one external user, one address and
-- one chain. The wallet origin claims it with a single-use code and deposits a new passkey, which
-- stays inert: no credential, no session, no owner. Only after the chain shows the account running
-- the Next Gen implementation with that key as an owner does completion insert the credential,
-- bound to the imported address rather than one derived from the key.

CREATE TABLE wallet_imports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  -- The tenant's user. The users row may not exist yet; completion creates it.
  external_id text NOT NULL,
  wallet_address text NOT NULL,
  chain_id bigint NOT NULL,
  -- The only origin the wallet origin posts the deposited key to, validated against the tenant's
  -- allowed_dapp_origins when the slot was opened.
  return_origin text NOT NULL,
  -- Routes the ceremony; authorises nothing. Globally unique so a claim resolves the slot.
  claim_code text NOT NULL UNIQUE,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'filled', 'consumed', 'expired')),
  credential_id text,
  cose_public_key bytea,
  public_key_x text,
  public_key_y text,
  transports text[],
  -- Where the deposited passkey is stored and the device and browser it was created on (PS-1, as in
  -- pending_additions). Read at fill, copied to the credential at completion. Display only.
  aaguid text,
  device_type text,
  backed_up boolean,
  added_device text,
  added_browser text,
  created_at timestamptz NOT NULL DEFAULT now(),
  -- An open slot must be filled by this time.
  expires_at timestamptz NOT NULL,
  filled_at timestamptz,
  -- A filled slot shows as completable until this time, then as expired. An expired slot that holds a
  -- key still completes when the chain shows that key as an owner: by then the irreversible upgrade
  -- may have landed, and the deposited key is the user's only way back into Giano.
  completable_until timestamptz,
  consumed_at timestamptz,
  -- The credential completion created, so a retried completion answers with the same one.
  bound_credential_id uuid REFERENCES credentials(id) ON DELETE SET NULL
);
CREATE INDEX wallet_imports_tenant_wallet_idx ON wallet_imports (tenant_id, lower(wallet_address));
CREATE INDEX wallet_imports_expires_at_idx ON wallet_imports (expires_at);

-- An import claim gets a challenge kind of its own, so neither registration/verify nor the
-- pending-addition fill can redeem it, and the import fill cannot redeem theirs.
ALTER TABLE challenges DROP CONSTRAINT challenges_kind_check;
ALTER TABLE challenges ADD CONSTRAINT challenges_kind_check
  CHECK (kind IN ('registration', 'authentication', 'pending-addition', 'wallet-import'));
