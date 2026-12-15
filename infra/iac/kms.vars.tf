# §8.2, openspec hsm-signing-keys D7

variable "sponsorship_signer_keys" {
  description = "how many KMS keys the sponsorship signer pool holds, per workspace: the active key and a standby key (openspec hsm-signing-keys D7)"
  type        = map(number)
  default     = { dev = 2, stg = 2, prd = 2 }

  # Raising a workspace's count adds keys. Lowering it fails on prevent_destroy until the
  # highest-numbered key and alias are taken out of the state: see the header of kms.tf.
  #
  # kms.tf indexes the map by workspace. The cap of 100 keys comes from IAM, not from range():
  # kms.tf lists every key ARN in an inline policy on wallet-api's task role, and a role's
  # inline policies share a 10,240-character quota. At about 80 characters an ARN, 100 keys
  # leave room for the ECS Exec policy. Without the cap, an apply could create the keys and
  # only then fail at the policy.
  validation {
    condition     = alltrue([for n in values(var.sponsorship_signer_keys) : n >= 1 && n <= 100 && floor(n) == n])
    error_message = "Each workspace needs from 1 to 100 sponsorship signer keys, as a whole number."
  }

  validation {
    condition     = alltrue([for w in ["dev", "stg", "prd"] : contains(keys(var.sponsorship_signer_keys), w)])
    error_message = "sponsorship_signer_keys needs an entry for each workspace: dev, stg and prd."
  }
}
