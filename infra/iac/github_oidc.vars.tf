# §10.5

variable "gha_allowed_refs" {
  description = "branches whose jobs may assume the deploy role WITHOUT a GitHub Environment. Only dev, and only main: docker.yml's ECR push has no environment. Empty in stg and prd, where the only way in is a job in the workspace's GitHub Environment"
  type        = map(list(string))
  default = {
    dev = ["main"]
    stg = []
    prd = []
  }
}

variable "gha_allowed_workflows" {
  description = "workflow files, as the token's job_workflow_ref claim names them, whose jobs may assume the deploy role. deploy.yml rolls services in every environment; docker.yml pushes images to the dev ECR only. The ref is the branch the workflow file is read from"
  type        = map(list(string))
  default = {
    dev = [
      "appliedblockchain/giano/.github/workflows/deploy.yml@refs/heads/main",
      "appliedblockchain/giano/.github/workflows/docker.yml@refs/heads/main",
    ]
    stg = ["appliedblockchain/giano/.github/workflows/deploy.yml@refs/heads/main"]
    prd = ["appliedblockchain/giano/.github/workflows/deploy.yml@refs/heads/main"]
  }
}
