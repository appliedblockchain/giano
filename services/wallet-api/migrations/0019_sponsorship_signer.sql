-- The active sponsorship signer in the database (openspec change hsm-signing-keys, design D3, G8).
--
-- One row (id = 1): one key signs sponsorship authorisations for every chain. `kind` is 'local' (a
-- private key in wallet-api's environment) or 'hsm' (an AWS KMS key, named by its key ARN in
-- `key_ref`). No private key is ever stored: a 'local' row has no key_ref, and wallet-api signs with
-- the key from its environment only when that key has the stored address. `version` guards a write
-- with If-Match. wallet-api seeds the row from its environment at boot when there is none; nothing
-- here inserts one, because the signer is runtime configuration.
--
-- The history is append-only: 'seed' (written by wallet-api at boot), 'update' (a platform admin), or
-- 'environment' (in an environment with no admin app, where the environment chooses the signer and the
-- row only records it). `before` and `after` hold { kind, keyRef, address }.

CREATE TABLE sponsorship_signer (
  id smallint PRIMARY KEY DEFAULT 1 CHECK (id = 1),
  kind text NOT NULL CHECK (kind IN ('local', 'hsm')),
  -- The KMS key ARN: set for 'hsm' only.
  key_ref text,
  -- The signer's address, lower case.
  address text NOT NULL CHECK (address ~ '^0x[0-9a-f]{40}$'),
  version integer NOT NULL DEFAULT 1,
  updated_at timestamptz NOT NULL DEFAULT now(),
  -- 'platform-admin:<id>:<address>' | 'system:seed' | 'system:environment'
  updated_by text NOT NULL,
  CONSTRAINT sponsorship_signer_key_ref_only_for_hsm CHECK ((kind = 'hsm') = (key_ref IS NOT NULL))
);

CREATE TABLE sponsorship_signer_history (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  action text NOT NULL CHECK (action IN ('seed', 'update', 'environment')),
  actor text NOT NULL,
  platform_admin_session_id uuid REFERENCES platform_admin_sessions (id),
  before jsonb,
  after jsonb NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX sponsorship_signer_history_created_idx ON sponsorship_signer_history (created_at, id);
