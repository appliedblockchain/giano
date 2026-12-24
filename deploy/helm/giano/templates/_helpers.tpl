{{- define "giano.tag" -}}
{{- .Values.global.imageTag | default .Chart.AppVersion -}}
{{- end -}}

{{- define "giano.image" -}}
{{- $registry := .root.Values.global.imageRegistry -}}
{{- printf "%s/%s:%s" $registry .name (include "giano.tag" .root) -}}
{{- end -}}

{{- define "giano.labels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "giano.expectedOrigins" -}}
{{- join "," .Values.config.expectedOrigins -}}
{{- end -}}

{{- /*
Secrets: each workload reads only its own k8s Secret (see values.yaml), so a compromised pod
exposes only its own keys.
*/}}
{{- define "giano.walletApiSecret" -}}
{{- required "walletApi.existingSecret is required (a k8s Secret with DATABASE_URL, GIANO_DEPLOYMENT_CLASS and, on testnet or production, METRICS_BEARER_TOKEN)" .Values.walletApi.existingSecret -}}
{{- end -}}

{{- define "giano.bundlerSecret" -}}
{{- $name := required "bundler.existingSecret is required when bundler.enabled (a k8s Secret with BUNDLER_EXECUTOR_PRIVATE_KEYS)" .Values.bundler.existingSecret -}}
{{- if eq $name .Values.walletApi.existingSecret }}
{{- fail "bundler.existingSecret must not be walletApi.existingSecret: wallet-api loads its whole Secret, so it would receive the executor keys" }}
{{- end }}
{{- $name -}}
{{- end -}}

{{- /*
The chain document (packages/contracts/chains.ts), the only chain configuration: config.chains, a
list with one entry per served chain. Fails when it is empty, and when a scalar value removed in
10.0.0 is still set, naming the field that replaces it: rendering anyway would deploy a chain list
that differs from what the values file says.
*/}}
{{- define "giano.checkChains" -}}
{{- $removed := list
  (list "chainId" "chainId in the config.chains entry")
  (list "rpcUrl" "rpcUrl in the config.chains entry")
  (list "bundlerUrl" "walletApi.bundlerUrl in the config.chains entry")
  (list "entryPointAddress" "entryPoint in the config.chains entry")
  (list "factoryAddress" "walletApi.factory in the config.chains entry (and factoryAddress in a walletWeb.chains entry)")
  (list "paymasterAddress" "testPaymasterAddress in a walletWeb.chains entry") -}}
{{- range $removed }}
{{- if get $.Values.config (index . 0) }}
{{- fail (printf "config.%s is no longer read: set %s" (index . 0) (index . 1)) }}
{{- end }}
{{- end }}
{{- if not .Values.config.chains }}
{{- fail "config.chains is required: a list with one entry per served chain (chainId, name, rpcUrl, then a section per service)" }}
{{- end }}
{{- range .Values.config.chains }}
{{- if not .chainId }}
{{- fail "config.chains: every entry needs a chainId" }}
{{- end }}
{{- end }}
{{- end -}}

{{- define "giano.chains" -}}
{{- include "giano.checkChains" . -}}
{{- toJson .Values.config.chains -}}
{{- end -}}

{{- /*
The wallet's chain list, published to the browser: walletWeb.chains when set. Otherwise one
descriptor per config.chains entry: its chainId and name, and its walletApi.factory as
factoryAddress. Nothing else of the backend document reaches the browser.
*/}}
{{- define "giano.walletChains" -}}
{{- include "giano.checkChains" . -}}
{{- if .Values.walletWeb.chains -}}
{{- toJson .Values.walletWeb.chains -}}
{{- else -}}
{{- $chains := list -}}
{{- range .Values.config.chains -}}
{{- $chain := dict "chainId" .chainId -}}
{{- with .name }}{{- $_ := set $chain "name" . }}{{- end -}}
{{- with (dig "walletApi" "factory" "" .) }}{{- $_ := set $chain "factoryAddress" . }}{{- end -}}
{{- $chains = append $chains $chain -}}
{{- end -}}
{{- toJson $chains -}}
{{- end -}}
{{- end -}}

{{- /*
The chain the contracts deployer Job verifies: the config.chains entry with deployer.chainId, or
the first entry. Returned as JSON; read it with fromJson.
*/}}
{{- define "giano.deployerChain" -}}
{{- include "giano.checkChains" . -}}
{{- $found := dict -}}
{{- if .Values.deployer.chainId -}}
{{- range .Values.config.chains -}}
{{- if eq (int64 .chainId) (int64 $.Values.deployer.chainId) }}{{- $found = . }}{{- end -}}
{{- end -}}
{{- if not $found -}}
{{- fail (printf "deployer.chainId %d is not a chain of config.chains" (int64 .Values.deployer.chainId)) -}}
{{- end -}}
{{- else -}}
{{- $found = first .Values.config.chains -}}
{{- end -}}
{{- toJson $found -}}
{{- end -}}
