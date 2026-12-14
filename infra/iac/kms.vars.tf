# §8.2, openspec hsm-signing-keys D7

variable "sponsorship_signer_keys" {
  description = "how many KMS keys the sponsorship signer pool holds, per workspace: the active key and a standby key (openspec hsm-signing-keys D7)"
  type        = map(number)
  default     = { dev = 2, stg = 2, prd = 2 }

  # kms.tf indexes the map by workspace, and range() makes at most 1,024 elements.
  validation {
    condition     = alltrue([for n in values(var.sponsorship_signer_keys) : n >= 1 && n <= 1024 && floor(n) == n])
    error_message = "Each workspace needs from 1 to 1,024 sponsorship signer keys, as a whole number."
  }

  validation {
    condition     = alltrue([for w in ["dev", "stg", "prd"] : contains(keys(var.sponsorship_signer_keys), w)])
    error_message = "sponsorship_signer_keys needs an entry for each workspace: dev, stg and prd."
  }
}
