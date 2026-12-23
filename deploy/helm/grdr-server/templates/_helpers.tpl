{{- define "grdr-server.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "grdr-server.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "grdr-server.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "grdr-server.labels" -}}
helm.sh/chart: {{ include "grdr-server.chart" . }}
{{ include "grdr-server.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: Helm
{{- end -}}

{{- define "grdr-server.selectorLabels" -}}
app.kubernetes.io/name: {{ include "grdr-server.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "grdr-server.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "grdr-server.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "grdr-server.image" -}}
{{- $zero := "sha256:0000000000000000000000000000000000000000000000000000000000000000" -}}
{{- if or (not .Values.image.digest) (not (regexMatch "^sha256:[0-9a-f]{64}$" .Values.image.digest)) (eq .Values.image.digest $zero) -}}
{{- fail "grdr-server image.digest is not set: install the chart from a release, which carries the image digest, or set image.digest to a non-zero sha256:<64 hex> digest from release-manifest.json (D-59)" -}}
{{- end -}}
{{- printf "%s/%s@%s" (.Values.global.imageRegistry | trimSuffix "/") .Values.image.repository .Values.image.digest -}}
{{- end -}}

{{- define "grdr-server.validate" -}}
{{- include "grdr-server.validateReplicas" . -}}
{{- $badCidr := "^(?:(?:[0-9]{1,3}\\.){3}[0-9]{1,3}/[01]$|0\\.|127\\.|(?:[0-9]|[1-9][0-9]|1[0-8][0-9]|19[01])\\.[^/]+/[0-7]$|169\\.(?:254\\.|[^/]+/[0-8]$|(?:1[2-9][0-9]|2[0-4][0-9]|25[0-5])\\.[^/]+/(?:9|1[0-5])$)|[0-9A-Fa-f:]+/[0-7]$|(?:0+:)+:(?:0+:)*0*/|::(?:0+:)*0*/|(?:0+:){1,7}0+/|(?:::(?:0+:)*|(?:0+:){1,7}:?(?:0+:)*)0*1/|(?:(?:0+:)+:(?:0+:)*|::(?:0+:)*|(?:0+:){5})(?:[^/]*/(?:[0-7]?[0-9]|80)$|[89a-fA-F][0-9a-fA-F]{3}:[^/]+/81$|[c-fC-F][0-9a-fA-F]{3}:[^/]+/82$|[eEfF][0-9a-fA-F]{3}:[^/]+/83$|[fF][0-9a-fA-F]{3}:[^/]+/84$|[fF][89a-fA-F][0-9a-fA-F]{2}:[^/]+/85$|[fF][c-fC-F][0-9a-fA-F]{2}:[^/]+/86$|[fF][eEfF][0-9a-fA-F]{2}:[^/]+/87$|[fF]{2}[0-9a-fA-F]{2}:[^/]+/88$|[fF]{2}[89a-fA-F][0-9a-fA-F]:[^/]+/89$|[fF]{2}[c-fC-F][0-9a-fA-F]:[^/]+/90$|[fF]{2}[eEfF][0-9a-fA-F]:[^/]+/91$|[fF]{3}[0-9a-fA-F]:[^/]+/92$|[fF]{3}[89a-fA-F]:[^/]+/93$|[fF]{3}[c-fC-F]:[^/]+/94$|[fF]{3}[eEfF]:[^/]+/95$|[fF]{4}:)|[fF][dD][0-9a-fA-F]{2}:[^/]+/8$|[fF][dD][0-7][0-9a-fA-F]:[^/]+/(?:9|1[0-5])$|[fF][dD]00:[^/]+/16$|[fF][dD]00:(?:[0-7][0-9a-fA-F]{3}|[0-9a-fA-F]{1,3}|):[^/]*/17$|[fF][dD]00:(?:[0-3][0-9a-fA-F]{3}|[0-9a-fA-F]{1,3}|):[^/]*/18$|[fF][dD]00:(?:[01][0-9a-fA-F]{3}|[0-9a-fA-F]{1,3}|):[^/]*/19$|[fF][dD]00:(?:0[0-9a-fA-F]{3}|[0-9a-fA-F]{1,3}|):[^/]*/20$|[fF][dD]00:0*[89a-fA-F][0-9a-fA-F]{2}:[^/]+/21$|[fF][dD]00:0*[c-fC-F][0-9a-fA-F]{2}:[^/]+/22$|[fF][dD]00:0*[eEfF][0-9a-fA-F]{2}:[^/]+/23$|[fF][dD]00:0*[eE][0-9a-fA-F]{2}:[^/]+/24$|[fF][dD]00:0*[eE][89a-fA-F][0-9a-fA-F]:[^/]+/25$|[fF][dD]00:0*[eE][c-fC-F][0-9a-fA-F]:[^/]+/26$|[fF][dD]00:0*[eE][cCdD][0-9a-fA-F]:[^/]+/27$|[fF][dD]00:0*[eE][cC][0-9a-fA-F]:[^/]+/28$|[fF][dD]00:0*[eE][cC][0-7]:[^/]+/29$|[fF][dD]00:0*[eE][cC][0-3]:[^/]+/30$|[fF][dD]00:0*[eE][cC][23]:[^/]+/31$|[fF][dD]00:0*[eE][cC]2[:/]|[fF][eE][0-9a-fA-F]{2}:[^/]+/8$|[fF][eE][89aAbB][0-9a-fA-F]:)" -}}
{{- range .Values.extraEnv -}}
{{- if not (regexMatch "^(RUST_LOG|RUST_BACKTRACE|OTEL_[A-Z0-9_]+)$" .name) -}}
{{- fail (printf "extraEnv allows only RUST_LOG, RUST_BACKTRACE, or OTEL_*; got %s" .name) -}}
{{- end -}}
{{- end -}}
{{- range .Values.networkPolicy.allowEgressCidrs -}}
{{- if or (not .) (regexMatch $badCidr .) -}}
{{- fail (printf "networkPolicy.allowEgressCidrs cannot contain empty, wildcard, loopback, or IMDS/link-local CIDR %q" .) -}}
{{- end -}}
{{- end -}}
{{- range .Values.operator.ingress.allowCidrs -}}
{{- if or (not .) (regexMatch $badCidr .) -}}
{{- fail (printf "operator.ingress.allowCidrs cannot contain empty, wildcard, loopback, or IMDS/link-local CIDR %q" .) -}}
{{- end -}}
{{- end -}}
{{- if eq (int .Values.service.targetPort) (int .Values.operator.listenPort) -}}
{{- fail "service.targetPort must be distinct from operator.listenPort" -}}
{{- end -}}
{{- if and .Values.metrics.enabled (or (eq (int .Values.metrics.port) (int .Values.service.targetPort)) (eq (int .Values.metrics.port) (int .Values.operator.listenPort))) -}}
{{- fail "metrics.port must be distinct from the API and operator ports" -}}
{{- end -}}
{{- if or (eq (int .Values.probes.port) (int .Values.service.targetPort)) (eq (int .Values.probes.port) (int .Values.operator.listenPort)) (and .Values.metrics.enabled (eq (int .Values.probes.port) (int .Values.metrics.port))) -}}
{{- fail "probes.port must be distinct from the API, operator, and metrics ports" -}}
{{- end -}}
{{- if not (trim .Values.existingSecret) -}}
{{- fail "set existingSecret to a Secret with the keys api-token, enroll-token and, while operator.enabled is true, operator-token" -}}
{{- end -}}
{{- if and (ne .Values.profile "embedded") (not (trim .Values.storage.database.existingSecret)) -}}
{{- fail "storage.database.existingSecret must be set for ha and distributed profiles" -}}
{{- end -}}
{{- if ne .Values.profile "embedded" -}}
{{- $migrationKey := trim .Values.storage.database.migrationUrlKey -}}
{{- if or (not $migrationKey) (eq $migrationKey (trim .Values.storage.database.urlKey)) -}}
{{- fail "storage.database.migrationUrlKey must name a separate Secret key for the migration role" -}}
{{- end -}}
{{- $operatorKey := trim .Values.storage.database.operatorUrlKey -}}
{{- if or (not $operatorKey) (eq $operatorKey (trim .Values.storage.database.urlKey)) (eq $operatorKey $migrationKey) -}}
{{- fail "storage.database.operatorUrlKey must name a separate Secret key for the grdr_operator role" -}}
{{- end -}}
{{- end -}}
{{- $natsUrl := trim .Values.storage.nats.url -}}
{{- if eq .Values.profile "distributed" -}}
{{- if not (regexMatch "^tls://([A-Za-z0-9.-]+|\\[[0-9A-Fa-f:]+\\]):[0-9]{1,5}$" $natsUrl) -}}
{{- fail "storage.nats.url must be a tls://host:port address for the distributed profile" -}}
{{- end -}}
{{- else if or $natsUrl (trim .Values.storage.nats.existingSecret) -}}
{{- fail "storage.nats requires the distributed profile" -}}
{{- end -}}
{{- $objEndpoint := trim .Values.storage.objectStore.endpoint -}}
{{- $objBucket := trim .Values.storage.objectStore.bucket -}}
{{- $objPrefix := trim .Values.storage.objectStore.prefix -}}
{{- $objRegion := trim .Values.storage.objectStore.region -}}
{{- if $objEndpoint -}}
{{- if regexMatch "[@?#]" $objEndpoint -}}
{{- fail "storage.objectStore.endpoint must omit credentials, query parameters, and fragments" -}}
{{- end -}}
{{- if not (regexMatch "^https://[^/?#@\\s]+" $objEndpoint) -}}
{{- fail "storage.objectStore.endpoint must use https://" -}}
{{- end -}}
{{- end -}}
{{- if and $objPrefix (not $objBucket) -}}
{{- fail "storage.objectStore.prefix requires storage.objectStore.bucket" -}}
{{- end -}}
{{- if $objBucket -}}
{{- if eq .Values.profile "embedded" -}}
{{- fail "storage.objectStore.bucket is not supported for the embedded profile" -}}
{{- end -}}
{{- if or (not $objEndpoint) (not $objRegion) -}}
{{- fail "storage.objectStore.endpoint and storage.objectStore.region must be set when storage.objectStore.bucket is set" -}}
{{- end -}}
{{- end -}}
{{- $objDir := trimSuffix "/" (trim .Values.storage.objectStore.dir) -}}
{{- if or (eq $objDir "/var/lib/grdr") (hasPrefix "/var/lib/grdr/" $objDir) -}}
{{- fail "PF-04 violation: storage.objectStore.dir must be isolated outside /var/lib/grdr" -}}
{{- end -}}
{{- if and .Values.ingress.enabled (not (trim .Values.ingress.host)) -}}
{{- fail "ingress.host must be set when ingress.enabled is true" -}}
{{- end -}}
{{- if and .Values.ingress.enabled (not .Values.ingress.tls.enabled) -}}
{{- fail "ingress.tls.enabled must remain true when ingress.enabled is true" -}}
{{- end -}}
{{- if and .Values.ingress.enabled .Values.ingress.tls.enabled (not (trim .Values.ingress.tls.secretName)) -}}
{{- fail "ingress.tls.secretName must be set when ingress.tls.enabled is true" -}}
{{- end -}}
{{- if and .Values.operator.enabled .Values.operator.ingress.enabled (not (trim .Values.operator.ingress.host)) -}}
{{- fail "operator.ingress.host must be set when operator.ingress.enabled is true" -}}
{{- end -}}
{{- if and .Values.operator.enabled .Values.operator.ingress.enabled (not .Values.operator.ingress.tls.enabled) -}}
{{- fail "operator.ingress.tls.enabled must remain true when operator.ingress.enabled is true" -}}
{{- end -}}
{{- if and .Values.operator.enabled .Values.operator.ingress.enabled .Values.operator.ingress.tls.enabled (not (trim .Values.operator.ingress.tls.secretName)) -}}
{{- fail "operator.ingress.tls.secretName must be set when operator.ingress.tls.enabled is true" -}}
{{- end -}}
{{- $apiHost := trimSuffix "." (lower (trim .Values.ingress.host)) -}}
{{- $opHost := trimSuffix "." (lower (trim .Values.operator.ingress.host)) -}}
{{- $publicHost := trimSuffix "." (lower ((urlParse (trim .Values.publicUrl)).hostname | default "")) -}}
{{- if and .Values.ingress.enabled .Values.operator.enabled .Values.operator.ingress.enabled (eq $apiHost $opHost) -}}
{{- fail "D-70 violation: operator.ingress.host must be distinct from ingress.host" -}}
{{- end -}}
{{- if and .Values.operator.enabled .Values.operator.ingress.enabled -}}
{{- if and (trim .Values.publicUrl) (eq $publicHost $opHost) -}}
{{- fail "D-70 violation: publicUrl must use a hostname distinct from operator.ingress.host" -}}
{{- end -}}
{{- range $annKey, $_ := .Values.operator.ingress.annotations -}}
{{- $normKey := regexReplaceAll "\\s+" (lower $annKey) "" -}}
{{- if or (eq $normKey "nginx.ingress.kubernetes.io/whitelist-source-range") (eq $normKey "haproxy.org/allow-list") (hasSuffix "/whitelist-source-range" $normKey) (hasSuffix "/allow-list" $normKey) -}}
{{- fail (printf "operator.ingress.annotations must not override source allow-list annotation %q; use operator.ingress.allowCidrs" $annKey) -}}
{{- end -}}
{{- end -}}
{{- if and (not .Values.operator.ingress.allowCidrs) (not .Values.operator.ingress.allowNamespaces) -}}
{{- fail "set operator.ingress.allowCidrs or operator.ingress.allowNamespaces when operator.ingress.enabled is true" -}}
{{- end -}}
{{- if and (not .Values.operator.ingress.allowCidrs) (or (not .Values.networkPolicy.enabled) (not (trim .Values.operator.clientCA.existingSecret))) -}}
{{- fail "operator.ingress.allowNamespaces without operator.ingress.allowCidrs requires networkPolicy.enabled=true and operator.clientCA.existingSecret (mTLS)" -}}
{{- end -}}
{{- if not (trim .Values.operator.ingress.proxyTlsExistingSecret) -}}
{{- fail "set operator.ingress.proxyTlsExistingSecret to verify the Operator HTTPS backend" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.ingress.enabled $publicHost (ne $publicHost $apiHost) -}}
{{- fail "publicUrl hostname must match ingress.host when the Console ingress is enabled" -}}
{{- end -}}
{{- if and .Values.ingress.enabled (not (trim .Values.ingress.proxyTlsExistingSecret)) -}}
{{- fail "set ingress.proxyTlsExistingSecret to verify the Console HTTPS backend" -}}
{{- end -}}
{{- if not (include "grdr-server.consoleTlsSecret" .) -}}
{{- fail "set secrets.tlsExistingSecret or ingress.tls.secretName for Console HTTPS" -}}
{{- end -}}
{{- if and .Values.operator.enabled (not (include "grdr-server.operatorTlsSecret" .)) -}}
{{- fail "set operator.tlsExistingSecret or operator.ingress.tls.secretName for Operator HTTPS" -}}
{{- end -}}
{{- if and .Values.networkPolicy.enabled (ne .Values.profile "embedded") (not .Values.networkPolicy.allowEgressNamespaces) (not .Values.networkPolicy.allowEgressCidrs) -}}
{{- fail "set networkPolicy.allowEgressNamespaces or networkPolicy.allowEgressCidrs so the server can reach PostgreSQL, or set networkPolicy.enabled to false" -}}
{{- end -}}
{{- end -}}

{{- define "grdr-server.consoleTlsSecret" -}}
{{- default (trim .Values.ingress.tls.secretName) (trim .Values.secrets.tlsExistingSecret) -}}
{{- end -}}

{{- define "grdr-server.operatorTlsSecret" -}}
{{- default (trim .Values.operator.ingress.tls.secretName) (trim .Values.operator.tlsExistingSecret) -}}
{{- end -}}

{{- define "grdr-server.operatorHost" -}}
{{- if and .Values.operator.enabled .Values.operator.ingress.enabled -}}
{{- trimSuffix "." (lower (trim .Values.operator.ingress.host)) -}}
{{- else -}}
{{- printf "%s-operator" (include "grdr-server.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "grdr-server.backendTlsAnnotations" -}}
nginx.ingress.kubernetes.io/backend-protocol: HTTPS
nginx.ingress.kubernetes.io/proxy-ssl-name: {{ trimSuffix "." (lower (trim .host)) | quote }}
nginx.ingress.kubernetes.io/proxy-ssl-protocols: TLSv1.3
nginx.ingress.kubernetes.io/proxy-ssl-secret: {{ printf "%s/%s" .namespace (trim .secret) | quote }}
nginx.ingress.kubernetes.io/proxy-ssl-server-name: "on"
nginx.ingress.kubernetes.io/proxy-ssl-verify: "on"
nginx.ingress.kubernetes.io/ssl-passthrough: "false"
nginx.ingress.kubernetes.io/ssl-redirect: "true"
{{- end -}}
