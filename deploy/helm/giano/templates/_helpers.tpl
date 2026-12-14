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

{{- define "giano.bundlerExecutorKind" -}}
{{- $kind := .Values.bundler.executorKind | default "local" -}}
{{- if not (has $kind (list "local" "hsm")) }}
{{- fail (printf "bundler.executorKind must be local or hsm, not %q" $kind) }}
{{- end }}
{{- $kind -}}
{{- end -}}

{{- /*
The executor key ARNs for bundler.executorKind=hsm, comma-separated. The bundler checks each one
(a KMS key ARN, never an alias ARN, no ARN twice) and refuses to start otherwise.
*/}}
{{- define "giano.bundlerExecutorKeyRefs" -}}
{{- $refs := .Values.bundler.executorKeyRefs | default list -}}
{{- if not $refs }}
{{- fail "bundler.executorKeyRefs is required when bundler.executorKind is hsm (one AWS KMS key ARN per executor lane)" }}
{{- end }}
{{- join "," $refs -}}
{{- end -}}

{{- define "giano.bundlerSecret" -}}
{{- $name := required "bundler.existingSecret is required when bundler.enabled and bundler.executorKind is local (a k8s Secret with BUNDLER_EXECUTOR_PRIVATE_KEYS)" .Values.bundler.existingSecret -}}
{{- if eq $name .Values.walletApi.existingSecret }}
{{- fail "bundler.existingSecret must not be walletApi.existingSecret: wallet-api loads its whole Secret, so it would receive the executor keys" }}
{{- end }}
{{- $name -}}
{{- end -}}
