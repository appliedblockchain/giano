variable "bundler_keep_tasks_ingress" {
  description = "Cutover only (§5.6): true keeps the old 4337-from-every-task rule on bundler-sg for one apply, while wallet-api rolls onto wallet-api-sg. Never set it in a tfvars file."
  type        = bool
  default     = false
}
