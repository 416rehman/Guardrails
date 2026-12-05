{{/*
Profiles whose adapter set is safe for more than one server replica, as a JSON array.
Mirrors contracts/support.toml [platform.replica_safe]; scripts/verify-deploy-artifacts.mjs
fails when the two differ.
*/}}
{{- define "grdr-server.replicaSafeProfiles" -}}
[]
{{- end -}}

{{/*
A profile that is not replica-safe runs exactly one server pod, during upgrades too.
*/}}
{{- define "grdr-server.validateReplicas" -}}
{{- if not (has .Values.profile (include "grdr-server.replicaSafeProfiles" . | fromJsonArray)) -}}
{{- if or (gt (int .Values.replicaCount) 1) .Values.autoscaling.enabled -}}
{{- fail (printf "the %s profile runs one server replica because its replicas do not share state yet: set replicaCount=1 and autoscaling.enabled=false" .Values.profile) -}}
{{- end -}}
{{- if and (eq .Values.upgrade.strategy "RollingUpdate") (not (has (toString .Values.upgrade.maxSurge) (list "0" "0%"))) -}}
{{- fail (printf "the %s profile runs one server replica, so an upgrade must not start a second pod: set upgrade.maxSurge=0 or upgrade.strategy=Recreate" .Values.profile) -}}
{{- end -}}
{{- end -}}
{{- end -}}
