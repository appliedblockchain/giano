# §7.1, §8.2 — TWO customer-managed keys, not one shared key: they protect different things
# with different blast radii, so a grant for either purpose is not a grant for both. Neither
# key can be changed on the resource it encrypts after creation (RDS especially — R12).

resource "aws_kms_key" "asm-kms-key" {
  description              = "${local.name_prefix}-asm-kms"
  enable_key_rotation      = true
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
  deletion_window_in_days  = 30

  tags = { Name = "${local.name_prefix}-asm-kms" }
}

resource "aws_kms_alias" "asm-kms-key-alias" {
  name          = "alias/${local.name_prefix}-asm-kms"
  target_key_id = aws_kms_key.asm-kms-key.key_id
}

resource "aws_kms_key" "rds-kms-key" {
  description              = "${local.name_prefix}-rds-kms"
  enable_key_rotation      = true
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
  deletion_window_in_days  = 30

  tags = { Name = "${local.name_prefix}-rds-kms" }
}

resource "aws_kms_alias" "rds-kms-key-alias" {
  name          = "alias/${local.name_prefix}-rds-kms"
  target_key_id = aws_kms_key.rds-kms-key.key_id
}

# ── Sponsorship signer key pool — openspec hsm-signing-keys D7 ──────────────────────────────
# secp256k1 signing keys for wallet-api's sponsorship signer. KMS generates each key, and the
# private key never leaves KMS. DevOps reads a new key's address with `aws kms get-public-key`
# and records it on an ABIP-8 Notion page, with the key ARN and no private key.
#
# A platform admin chooses the active key in paymaster-admin's Sponsorship signer tab, by key
# ARN. No service is configured with these aliases, and a switch never moves one: the aliases
# are names for people. A switch between the pool's keys needs no Terraform change.
#
# prevent_destroy: losing a key loses its address, which is registered on every paymaster.
#
# The pool cannot shrink by itself. Lowering var.sponsorship_signer_keys for a workspace makes
# the plan fail on prevent_destroy for the highest-numbered key and alias. First run
# `terraform state rm` on that key and its alias (aws_kms_key.sponsorship-signer["<n>"] and
# aws_kms_alias.sponsorship-signer["<n>"]): the key then stays in KMS, outside Terraform. Do
# this only for a key that is not the active signer in the Sponsorship signer tab.
#
# Rollback: never a plain revert. A revert removes the keys and prevent_destroy together, so
# the next apply schedules the keys' deletion. A key pending deletion cannot sign, even within
# the 30-day window. Roll back with a change that keeps the keys and aliases and removes only
# what must go. To stop wallet-api signing, remove the WalletApiSigns statement of the key
# policy as well as the task-role policy: a key policy statement that names the role grants
# kms:Sign by itself, without an IAM policy. To stop managing the keys in Terraform, run
# `terraform state rm` on the keys and aliases first: the keys then stay in KMS.

locals {
  sponsorship_signer_keys = toset([for n in range(1, var.sponsorship_signer_keys[terraform.workspace] + 1) : tostring(n)])
}

# NOT the usual root kms:* statement. With it, any IAM principal in the account with kms:Sign
# on * could sign as the paymaster signer. The account statement lists key administration only,
# with no kms:Sign and no kms:CreateGrant. It names each Get action, never kms:Get*:
# GetKeyPolicy and GetKeyRotationStatus, which every plan reads, and GetPublicKey, so DevOps can
# read a key's address. CreateAlias and DeleteAlias are for the aliases below. Without a root
# kms:* statement an IAM policy cannot add an action this policy leaves out, so dropping any of
# these breaks the apply or every later plan. Only wallet-api's task role may sign.
#
# A limit of this policy: kms:Put* includes kms:PutKeyPolicy, so any IAM principal whose IAM
# policy allows PutKeyPolicy on these keys (for example AdministratorAccess) can rewrite this
# policy and grant itself kms:Sign. Key administration is therefore as trusted as signing.
# CloudTrail logs every PutKeyPolicy, and the next plan shows a rewritten policy as drift.
data "aws_iam_policy_document" "sponsorship_signer_key_policy" {
  statement {
    sid = "AccountKeyAdministration"
    actions = [
      "kms:Describe*",
      "kms:List*",
      "kms:Put*",
      "kms:Update*",
      "kms:Enable*",
      "kms:Disable*",
      "kms:TagResource",
      "kms:UntagResource",
      "kms:ScheduleKeyDeletion",
      "kms:CancelKeyDeletion",
      "kms:GetKeyPolicy",
      "kms:GetKeyRotationStatus",
      "kms:CreateAlias",
      "kms:DeleteAlias",
      "kms:GetPublicKey",
    ]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }

  # ECS gives the task role to every container in the task, not only to wallet-api. With
  # Datadog on (stg and prd by default), the Datadog Agent and FireLens sidecars can also call
  # kms:Sign. Their images, pinned by digest in modules/aws/ecs-service/variables.tf, are part
  # of the signing trust boundary. Follow-up: sign in a task or service without sidecars.
  statement {
    sid       = "WalletApiSigns"
    actions   = ["kms:Sign", "kms:GetPublicKey"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = [module.svc-wallet-api.task_role_arn]
    }
  }
}

resource "aws_kms_key" "sponsorship-signer" {
  for_each = local.sponsorship_signer_keys

  description              = "${local.name_prefix}-sponsorship-signer-${each.key}"
  customer_master_key_spec = "ECC_SECG_P256K1"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 30
  policy                   = data.aws_iam_policy_document.sponsorship_signer_key_policy.json

  tags = { Name = "${local.name_prefix}-sponsorship-signer-${each.key}" }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "sponsorship-signer" {
  for_each = aws_kms_key.sponsorship-signer

  name          = "alias/${local.name_prefix}-sponsorship-signer-${each.key}"
  target_key_id = each.value.key_id
}

# The task role's side of the same grant: kms:Sign and kms:GetPublicKey on the pool's keys only.
# The wallet-api task definition does not change.
data "aws_iam_policy_document" "wallet_api_sponsorship_signer" {
  statement {
    sid       = "SponsorshipSignerKeys"
    actions   = ["kms:Sign", "kms:GetPublicKey"]
    resources = [for key in aws_kms_key.sponsorship-signer : key.arn]
  }
}

# aws_iam_role_policy carries no `tags` argument — exempt per §4.3.1
resource "aws_iam_role_policy" "wallet-api-sponsorship-signer" {
  name   = "${local.name_prefix}-wallet-api-sponsorship-signer"
  role   = module.svc-wallet-api.task_role_name
  policy = data.aws_iam_policy_document.wallet_api_sponsorship_signer.json
}
