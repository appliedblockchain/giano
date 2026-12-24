# §9.2, §9.3, §14 — seven near-identical services differing only in image, size, environment,
# secrets, and whether they get an ALB target. Target groups and listener rules live inside
# the ecs-service module (§9.3), not here.

# ── wallet-api — rule 10, api.* — §9.2, §9.3, §9.6, §14.2 ──────────────────────────────────
module "svc-wallet-api" {
  source = "./modules/aws/ecs-service"

  name_prefix  = local.name_prefix
  service      = "wallet-api"
  project_name = var.project_name

  cluster_arn  = aws_ecs_cluster.ecs.arn
  cluster_name = aws_ecs_cluster.ecs.name
  aws_region   = var.aws_region[terraform.workspace]
  account_id   = data.aws_caller_identity.current.account_id

  image              = "${module.ecr["wallet-api"].repository_url}:${local.image_tag}"
  image_tag          = local.image_tag
  ecr_repository_arn = module.ecr["wallet-api"].repository_arn
  cpu                = 512  # task-level
  memory             = 2048 # app 1024 + agent 256 + router 100 + headroom
  app_memory         = 1024
  container_port     = 8080
  desired_count      = var.ecs_desired_count[terraform.workspace]

  subnet_ids         = [aws_subnet.subnet-a-priv.id, aws_subnet.subnet-b-priv.id]
  security_group_ids = [aws_security_group.tasks-sg.id]

  environment = {
    GIANO_DEPLOYMENT_CLASS = "testnet"
    # The workspace IS the environment: services/wallet-api/src/environments.ts keys its platform
    # sign-in domain and bootstrap platform admins on dev / stg / prd.
    GIANO_ENVIRONMENT = terraform.workspace
    # The init container below runs the migrations; the API never does (§9.6).
    RUN_MIGRATIONS      = "false"
    SPONSORSHIP_ENABLED = "true"
    # The signer before the first switch is SPONSORSHIP_SIGNER_KEY_REF, in secret_arns below (openspec
    # hsm-signing-keys D3). wallet-api signs with it until a platform admin stores a signer in
    # paymaster-admin's Sponsorship signer tab. The stored signer then comes first, and a change to
    # the variable no longer switches the key. The KMS keys a platform admin can switch to are in kms.tf.
    PAYMASTER_WATCHER_ENABLED = "true"
    LOG_LEVEL                 = "info"
    # The ALB and the wallet UI's nginx both connect from inside the VPC, so trusting the VPC
    # CIDR makes request.ip the real client on both paths, which the per-IP ceremony rate limit
    # needs. A hop count cannot work: the API host is one hop away, the wallet's /api path two.
    TRUST_PROXY = var.vpc_cidr[terraform.workspace]
    # No CHAIN_ID / RPC_URL / BUNDLER_URL / SPONSORSHIP_PAYMASTER_ADDRESS: GIANO_CHAINS
    # carries them per chain and is the only chain configuration; wallet-api refuses to start
    # while one of the removed single-chain variables is set (§14.2). Each chain submits to the
    # bundler at <BUNDLER_BASE_URL>/<chainId>.
    BUNDLER_BASE_URL = "http://bundler.${aws_service_discovery_private_dns_namespace.ns.name}:4337"
    # ENTRYPOINT_ADDRESS and FACTORY_ADDRESS deliberately unset — both chains are in the
    # contracts registry and default correctly from it.
  }
  secret_arns = {
    DATABASE_URL = aws_secretsmanager_secret.database-url.arn
    # Composed by hand in 1Password, not by Terraform: each entry's rpcUrl embeds a QuickNode
    # key, and an ECS secret substitutes a WHOLE variable from ONE ARN (§7.3). The backend chain
    # document (packages/contracts/chains.ts), read by the bundler and paymaster-admin too.
    GIANO_CHAINS               = module.asm-app.secret_arns["chains"]
    SPONSORSHIP_SIGNER_KEY_REF = module.asm-app.secret_arns["sponsorship-signer-key"]
    METRICS_BEARER_TOKEN       = module.asm-app.secret_arns["metrics-bearer-token"]
  }
  asm_kms_key_arn = aws_kms_key.asm-kms-key.arn

  # §9.6 — before the API starts, in every task: migrations, then the environment's bootstrap
  # platform admins into an empty platform_admins table. Idempotent and safe across concurrent tasks (advisory
  # locks); a non-zero exit keeps the API from starting. Needs the database and nothing else.
  init_container = {
    command     = ["node", "dist/init.js"]
    secret_keys = ["DATABASE_URL"]
  }

  alb_enabled       = true
  alb_listener_arn  = aws_lb_listener.https.arn
  alb_rule_priority = 10
  alb_host_headers  = [local.hosts.api]
  health_check_path = "/healthz"
  # Must outlast the slowest migration: the init container runs them before wallet-api starts,
  # so until they complete /healthz doesn't exist to answer at all.
  health_check_grace_period_seconds = 120

  vpc_id                 = aws_vpc.vpc.id
  service_discovery_id   = aws_service_discovery_private_dns_namespace.ns.id
  log_retention_in_days  = var.log_retention_in_days[terraform.workspace]
  enable_execute_command = var.ecs_enable_execute_command[terraform.workspace]

  datadog_enabled     = var.datadog_enabled[terraform.workspace]
  datadog_site        = var.datadog_site
  datadog_api_key_arn = aws_secretsmanager_secret.datadog-api-key.arn
  datadog_source      = "nodejs"

  additional_tags = local.default_tags
}

# ── wallet-web — rule 40, wallet.* + every stock-UI tenant host — §9.2, §14.3 ───────────────
module "svc-wallet-web" {
  source = "./modules/aws/ecs-service"

  name_prefix  = local.name_prefix
  service      = "wallet-web"
  project_name = var.project_name

  cluster_arn  = aws_ecs_cluster.ecs.arn
  cluster_name = aws_ecs_cluster.ecs.name
  aws_region   = var.aws_region[terraform.workspace]
  account_id   = data.aws_caller_identity.current.account_id

  image              = "${module.ecr["wallet-web"].repository_url}:${local.image_tag}"
  image_tag          = local.image_tag
  ecr_repository_arn = module.ecr["wallet-web"].repository_arn
  cpu                = 256
  memory             = 1024
  app_memory         = 512
  container_port     = 8080
  desired_count      = var.ecs_desired_count[terraform.workspace]

  subnet_ids         = [aws_subnet.subnet-a-priv.id, aws_subnet.subnet-b-priv.id]
  security_group_ids = [aws_security_group.tasks-sg.id]

  environment = {
    # {chainId} only, per chain — rpcUrl/bundlerUrl are DELIBERATELY absent so wallet-kit
    # defaults each to wallet-api's same-origin relay (${walletApiUrl}/v1/rpc/${chainId},
    # .../v1/bundler/${chainId}). GIANO_CHAINS is the only chain configuration: the container
    # refuses to start while a removed single-chain variable (GIANO_CHAIN_ID, GIANO_SPONSORSHIP_MODE,
    # ...) is set (services/wallet-web/docker/entrypoint.sh). The sponsorship mode is each entry's
    # `sponsorship`; the variable set here before was never read beside GIANO_CHAINS, so removing
    # it changes nothing the wallet does.
    # A Silent Data chain also carries its name: the wallet knows only the public chains' names.
    GIANO_CHAINS = jsonencode(concat([
      { chainId = tonumber(var.chain_id) },
      { chainId = tonumber(var.chain_b_id) },
    ], [for c in local.silent_data_chains : { chainId = c.chain_id, name = c.name }]))
    GIANO_WALLET_API_UPSTREAM = "http://wallet-api.${local.name_prefix}.local:8080"
    # No GIANO_RPC_URL / GIANO_BUNDLER_URL / GIANO_CSP_CONNECT_SRC: the SPA reads and submits
    # through wallet-api's /api/v1/rpc and /api/v1/bundler relays for every chain in
    # GIANO_CHAINS, so no keyed RPC URL ever reaches the browser. R3 closed.
    # No dApp allowlist, RP ID or brand name: the SPA reads them from the tenant that owns the
    # host the browser used, through wallet-api's /v1/tenant-config (§16.4). Set them on the
    # tenant in the console.
  }
  secret_arns     = {}
  asm_kms_key_arn = aws_kms_key.asm-kms-key.arn

  alb_enabled                       = true
  alb_listener_arn                  = aws_lb_listener.https.arn
  alb_rule_priority                 = 40 # placed LAST of the wallet rules — §5.7
  alb_host_headers                  = local.stock_ui_wallet_hosts
  health_check_path                 = "/"
  health_check_grace_period_seconds = 30

  vpc_id                 = aws_vpc.vpc.id
  service_discovery_id   = aws_service_discovery_private_dns_namespace.ns.id
  log_retention_in_days  = var.log_retention_in_days[terraform.workspace]
  enable_execute_command = var.ecs_enable_execute_command[terraform.workspace]

  datadog_enabled     = var.datadog_enabled[terraform.workspace]
  datadog_site        = var.datadog_site
  datadog_api_key_arn = aws_secretsmanager_secret.datadog-api-key.arn
  datadog_source      = "nginx"

  additional_tags = local.default_tags
}

# ── custom-example — rule 20, example.* — §9.2, §14.4 ───────────────────────────────────────
module "svc-custom-example" {
  source = "./modules/aws/ecs-service"

  name_prefix  = local.name_prefix
  service      = "custom-example"
  project_name = var.project_name

  cluster_arn  = aws_ecs_cluster.ecs.arn
  cluster_name = aws_ecs_cluster.ecs.name
  aws_region   = var.aws_region[terraform.workspace]
  account_id   = data.aws_caller_identity.current.account_id

  image              = "${module.ecr["example"].repository_url}:${local.image_tag}"
  image_tag          = local.image_tag
  ecr_repository_arn = module.ecr["example"].repository_arn
  cpu                = 256
  memory             = 1024
  app_memory         = 512
  container_port     = 8080
  desired_count      = var.ecs_desired_count[terraform.workspace]

  subnet_ids         = [aws_subnet.subnet-a-priv.id, aws_subnet.subnet-b-priv.id]
  security_group_ids = [aws_security_group.tasks-sg.id]

  environment = {
    # The chains the dApp can address (services/custom-example/src/config.ts). Each rpcUrl is the
    # same-origin `/rpc/<chainId>` path nginx proxies to the keyed upstream in secret_arns below,
    # so the provider API key never reaches the browser (R17). Each entry's `defaultToken` is
    # Giano's test ERC-20 in dev (var.test_erc20_address).
    GIANO_CHAINS           = local.dapp_chains
    GIANO_WALLET_URL       = "https://${local.tenant_hosts.example.wallet}"
    GIANO_OTHER_WALLET_URL = var.byo_wallet_enabled[terraform.workspace] ? "https://${local.tenant_hosts.byoui.wallet}" : ""
    GIANO_APP_LABEL        = var.example_brand_name
  }
  secret_arns = {
    "GIANO_RPC_UPSTREAM_${var.chain_id}"   = module.asm-app.secret_arns["rpc-url-base-sepolia"]
    "GIANO_RPC_UPSTREAM_${var.chain_b_id}" = module.asm-app.secret_arns["rpc-url-eth-sepolia"]
  }
  asm_kms_key_arn = aws_kms_key.asm-kms-key.arn

  alb_enabled       = true
  alb_listener_arn  = aws_lb_listener.https.arn
  alb_rule_priority = 20
  alb_host_headers  = [local.tenant_hosts.example.dapp]
  health_check_path = "/"

  vpc_id                 = aws_vpc.vpc.id
  service_discovery_id   = aws_service_discovery_private_dns_namespace.ns.id
  log_retention_in_days  = var.log_retention_in_days[terraform.workspace]
  enable_execute_command = var.ecs_enable_execute_command[terraform.workspace]

  datadog_enabled     = var.datadog_enabled[terraform.workspace]
  datadog_site        = var.datadog_site
  datadog_api_key_arn = aws_secretsmanager_secret.datadog-api-key.arn
  datadog_source      = "nginx"

  additional_tags = local.default_tags
}

# ── custom-example-byoui — rule 25, byoui.* — the SAME image, two values differ — §9.2, §14.4
module "svc-custom-example-byoui" {
  count  = var.byo_wallet_enabled[terraform.workspace] ? 1 : 0
  source = "./modules/aws/ecs-service"

  name_prefix  = local.name_prefix
  service      = "custom-example-byoui"
  project_name = var.project_name

  cluster_arn  = aws_ecs_cluster.ecs.arn
  cluster_name = aws_ecs_cluster.ecs.name
  aws_region   = var.aws_region[terraform.workspace]
  account_id   = data.aws_caller_identity.current.account_id

  image              = "${module.ecr["example"].repository_url}:${local.image_tag}" # same image as custom-example
  image_tag          = local.image_tag
  ecr_repository_arn = module.ecr["example"].repository_arn
  cpu                = 256
  memory             = 1024
  app_memory         = 512
  container_port     = 8080
  desired_count      = var.ecs_desired_count[terraform.workspace]

  subnet_ids         = [aws_subnet.subnet-a-priv.id, aws_subnet.subnet-b-priv.id]
  security_group_ids = [aws_security_group.tasks-sg.id]

  environment = {
    GIANO_CHAINS           = local.dapp_chains # the same chains as custom-example, see _locals.tf
    GIANO_WALLET_URL       = "https://${local.tenant_hosts.byoui.wallet}"
    GIANO_OTHER_WALLET_URL = "https://${local.tenant_hosts.example.wallet}"
    GIANO_APP_LABEL        = var.byoui_brand_name
  }
  secret_arns = {
    "GIANO_RPC_UPSTREAM_${var.chain_id}"   = module.asm-app.secret_arns["rpc-url-base-sepolia"]
    "GIANO_RPC_UPSTREAM_${var.chain_b_id}" = module.asm-app.secret_arns["rpc-url-eth-sepolia"]
  }
  asm_kms_key_arn = aws_kms_key.asm-kms-key.arn

  alb_enabled       = true
  alb_listener_arn  = aws_lb_listener.https.arn
  alb_rule_priority = 25
  alb_host_headers  = [local.tenant_hosts.byoui.dapp]
  health_check_path = "/"

  vpc_id                 = aws_vpc.vpc.id
  service_discovery_id   = aws_service_discovery_private_dns_namespace.ns.id
  log_retention_in_days  = var.log_retention_in_days[terraform.workspace]
  enable_execute_command = var.ecs_enable_execute_command[terraform.workspace]

  datadog_enabled     = var.datadog_enabled[terraform.workspace]
  datadog_site        = var.datadog_site
  datadog_api_key_arn = aws_secretsmanager_secret.datadog-api-key.arn
  datadog_source      = "nginx"

  additional_tags = local.default_tags
}

# ── wallet-byo — rule 35, wallet.byoui.* — tenant byoui's OWN SPA — §9.2, §14.5 ─────────────
# Deliberately NOT on the bundler security group — R11: no route to a bundler at all, and no
# /bundler location either; chain reads and the bundler both go through wallet-api's /api relays.
module "svc-wallet-byo" {
  count  = var.byo_wallet_enabled[terraform.workspace] ? 1 : 0
  source = "./modules/aws/ecs-service"

  name_prefix  = local.name_prefix
  service      = "wallet-byo"
  project_name = var.project_name

  cluster_arn  = aws_ecs_cluster.ecs.arn
  cluster_name = aws_ecs_cluster.ecs.name
  aws_region   = var.aws_region[terraform.workspace]
  account_id   = data.aws_caller_identity.current.account_id

  image              = "${module.ecr["wallet-byo"].repository_url}:${local.image_tag}"
  image_tag          = local.image_tag
  ecr_repository_arn = module.ecr["wallet-byo"].repository_arn
  cpu                = 256
  memory             = 1024
  app_memory         = 512
  container_port     = 8080
  desired_count      = var.ecs_desired_count[terraform.workspace]

  subnet_ids         = [aws_subnet.subnet-a-priv.id, aws_subnet.subnet-b-priv.id]
  security_group_ids = [aws_security_group.tasks-sg.id] # NOT bundler-sg — R11

  environment = {
    BYO_WALLET_PORT          = "8080"
    WALLET_API_UPSTREAM      = "http://wallet-api.${local.name_prefix}.local:8080"
    SPONSORSHIP_MODE         = "service"
    BYO_ALLOWED_DAPP_ORIGINS = jsonencode(["https://${local.tenant_hosts.byoui.dapp}"])
    FACTORY_ADDRESS          = var.factory_address # required here, unlike everywhere else — §14.5
    # PAYMASTER_ADDRESS unset — service mode does not use the permissive fixture
    # No BYO_BUNDLER_PROXY_ENABLED, no RPC_UPSTREAM/RPC_B_UPSTREAM: serve.mjs no longer proxies
    # /bundler or /rpc at all — reads and the bundler go through wallet-api's /api/v1/rpc and
    # /api/v1/bundler relays for every chain. R11 closed.

    # The chains wallet-web serves, each with its name (services/wallet-byo/chains.mjs). CHAINS is
    # the only form: the fixture refuses to start while CHAIN_ID, CHAIN_NAME, CHAIN_B_ID or
    # CHAIN_B_NAME is set, so none is set here.
    CHAINS = jsonencode(concat([
      { chainId = tonumber(var.chain_id), name = var.chain_name },
      { chainId = tonumber(var.chain_b_id), name = var.chain_b_name },
    ], [for c in local.silent_data_chains : { chainId = c.chain_id, name = c.name }]))
  }
  secret_arns     = {}
  asm_kms_key_arn = aws_kms_key.asm-kms-key.arn

  alb_enabled       = true
  alb_listener_arn  = aws_lb_listener.https.arn
  alb_rule_priority = 35 # ABOVE rule 40 — a defensive ordering, §5.7
  alb_host_headers  = [local.tenant_hosts.byoui.wallet]
  health_check_path = "/"

  vpc_id                 = aws_vpc.vpc.id
  service_discovery_id   = aws_service_discovery_private_dns_namespace.ns.id
  log_retention_in_days  = var.log_retention_in_days[terraform.workspace]
  enable_execute_command = var.ecs_enable_execute_command[terraform.workspace]

  datadog_enabled     = var.datadog_enabled[terraform.workspace]
  datadog_site        = var.datadog_site
  datadog_api_key_arn = aws_secretsmanager_secret.datadog-api-key.arn
  datadog_source      = "nodejs"

  additional_tags = local.default_tags
}

# ── paymaster-admin — rule 30, paymaster.* — §9.2, §14.6 ────────────────────────────────────
module "svc-paymaster-admin" {
  source = "./modules/aws/ecs-service"

  name_prefix  = local.name_prefix
  service      = "paymaster-admin"
  project_name = var.project_name

  cluster_arn  = aws_ecs_cluster.ecs.arn
  cluster_name = aws_ecs_cluster.ecs.name
  aws_region   = var.aws_region[terraform.workspace]
  account_id   = data.aws_caller_identity.current.account_id

  image              = "${module.ecr["paymaster-admin"].repository_url}:${local.image_tag}"
  image_tag          = local.image_tag
  ecr_repository_arn = module.ecr["paymaster-admin"].repository_arn
  cpu                = 256
  memory             = 1024
  app_memory         = 512
  container_port     = 8080
  desired_count      = var.ecs_desired_count[terraform.workspace]

  subnet_ids         = [aws_subnet.subnet-a-priv.id, aws_subnet.subnet-b-priv.id]
  security_group_ids = [aws_security_group.tasks-sg.id]

  # The console's Platform area (specs/PLATFORM-ADMIN-SPECS.md §11.1): nginx proxies /api/* to
  # wallet-api over Cloud Map, same-origin, with the browser's Origin removed. Without it the
  # console is the read-only paymaster view and nobody can manage tenants or platform admins here.
  environment = {
    GIANO_WALLET_API_UPSTREAM = "http://wallet-api.${local.name_prefix}.local:8080"
  }

  # GIANO_DEPLOYMENTS is the only chain configuration. The removed single-deployment variables
  # (GIANO_CHAIN_ID / GIANO_PAYMASTER_ADDRESS / GIANO_ENVIRONMENT_LABEL / GIANO_REFRESH_SECONDS,
  # ...) must stay absent: the container refuses to start while one is set. Each of those lives in
  # its own descriptor instead.
  secret_arns = {
    # The SAME secret wallet-api reads as GIANO_CHAINS — one authored chain list for the
    # deployment, not a second copy to keep in step (§14.6). The console names its fields as a
    # chain descriptor names them, so the value needs no translation; the container drops the
    # fields it does not read before serving /config.json to a browser. Nothing here has to agree
    # with anything: the list the API serves IS the list the console administers.
    GIANO_DEPLOYMENTS = module.asm-app.secret_arns["chains"]

    # Nothing else. Each chain is proxied through the console's own origin by default, so the
    # QuickNode tokens in this secret never reach a browser and connect-src derives to 'self'
    # (§14.6) — GIANO_RPC_PROXY=false would undo both.
  }
  asm_kms_key_arn = aws_kms_key.asm-kms-key.arn

  alb_enabled       = true
  alb_listener_arn  = aws_lb_listener.https.arn
  alb_rule_priority = 30
  alb_host_headers  = [local.hosts.paymaster]
  health_check_path = "/"

  vpc_id                 = aws_vpc.vpc.id
  service_discovery_id   = aws_service_discovery_private_dns_namespace.ns.id
  log_retention_in_days  = var.log_retention_in_days[terraform.workspace]
  enable_execute_command = var.ecs_enable_execute_command[terraform.workspace]

  datadog_enabled     = var.datadog_enabled[terraform.workspace]
  datadog_site        = var.datadog_site
  datadog_api_key_arn = aws_secretsmanager_secret.datadog-api-key.arn
  datadog_source      = "nginx"

  additional_tags = local.default_tags
}

# ── bundler — no ALB target — §9.2, §14.7 ──────────────────────────────────────────────────
#
# One giano-bundler (services/bundler) serving every chain in the `chains` document, each at its
# own path (POST /<chainId>) with its own lanes, estimator and lookup — the per-chain isolation
# wallet-api keeps, inside one process (MC-50). One executor key serves every chain: nonces are
# per chain, and the EOA is funded on each (§13.2). One task, stopped before its replacement
# starts (no ALB, so the module deploys at 0%/100%): executors track nonces in memory, and two
# tasks on one key would race for them.
module "svc-bundler" {
  source = "./modules/aws/ecs-service"

  name_prefix  = local.name_prefix
  service      = "bundler"
  project_name = var.project_name

  cluster_arn  = aws_ecs_cluster.ecs.arn
  cluster_name = aws_ecs_cluster.ecs.name
  aws_region   = var.aws_region[terraform.workspace]
  account_id   = data.aws_caller_identity.current.account_id

  image              = "${module.ecr["bundler"].repository_url}:${local.image_tag}"
  image_tag          = local.image_tag
  ecr_repository_arn = module.ecr["bundler"].repository_arn
  cpu                = 512
  memory             = 2048
  app_memory         = 1024
  container_port     = 4337
  desired_count      = var.ecs_desired_count[terraform.workspace]

  subnet_ids         = [aws_subnet.subnet-a-priv.id, aws_subnet.subnet-b-priv.id]
  security_group_ids = [aws_security_group.bundler-sg.id] # reachable only from the tasks SG

  environment = {
    # GIANO_DEV_MODE deliberately unset — keeps the Anvil-key guard armed
  }
  # The SAME `chains` document wallet-api reads as GIANO_CHAINS. Its RPCs need eth_call state
  # overrides, not debug_traceCall: no trace-capable plan required. The executor secret keeps its
  # Alto-era name.
  secret_arns = {
    GIANO_CHAINS                  = module.asm-app.secret_arns["chains"]
    BUNDLER_EXECUTOR_PRIVATE_KEYS = module.asm-app.secret_arns["alto-executor-key"]
  }
  asm_kms_key_arn = aws_kms_key.asm-kms-key.arn

  alb_enabled = false # no target group, no listener rule, no hostname

  vpc_id                 = aws_vpc.vpc.id
  service_discovery_id   = aws_service_discovery_private_dns_namespace.ns.id
  log_retention_in_days  = var.log_retention_in_days[terraform.workspace]
  enable_execute_command = var.ecs_enable_execute_command[terraform.workspace]

  datadog_enabled     = var.datadog_enabled[terraform.workspace]
  datadog_site        = var.datadog_site
  datadog_api_key_arn = aws_secretsmanager_secret.datadog-api-key.arn
  datadog_source      = "nodejs"

  additional_tags = local.default_tags
}
