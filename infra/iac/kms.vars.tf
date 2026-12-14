# §8.2, openspec hsm-signing-keys D7

variable "sponsorship_signer_keys" {
  description = "how many KMS keys the sponsorship signer pool holds, per workspace: the active key and a standby key (openspec hsm-signing-keys D7)"
  type        = map(number)
  default     = { dev = 2, stg = 2, prd = 2 }

  validation {
    condition     = alltrue([for n in values(var.sponsorship_signer_keys) : n >= 1 && floor(n) == n])
    error_message = "Each workspace needs at least one sponsorship signer key, as a whole number."
  }
}
