{{- define "grdr-server.podSpec" -}}
{{- include "grdr-server.validate" . -}}
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
serviceAccountName: {{ include "grdr-server.serviceAccountName" . }}
automountServiceAccountToken: {{ .Values.serviceAccount.automountServiceAccountToken }}
securityContext:
  runAsNonRoot: true
  runAsUser: {{ .Values.security.runAsUser }}
  runAsGroup: {{ .Values.security.runAsGroup }}
  fsGroup: {{ .Values.security.fsGroup }}
  seccompProfile:
    type: RuntimeDefault
initContainers:
{{- if .Values.preflight.enabled }}
  - name: preflight
    image: {{ include "grdr-server.image" . }}
    imagePullPolicy: {{ .Values.image.pullPolicy }}
    command:
      - "/usr/local/bin/grdr"
      - "server"
      - "preflight"
      - "--check-pg-clock"
      - "--strict"
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      runAsNonRoot: true
      runAsUser: {{ .Values.security.runAsUser }}
      capabilities:
        drop: ["ALL"]
    {{- with .Values.preflight.resources }}
    resources:
      {{- toYaml . | nindent 6 }}
    {{- end }}
    env:
      {{- include "grdr-server.bootEnv" . | nindent 6 }}
    volumeMounts:
      - name: boot-config
        mountPath: /etc/grdr/server.toml
        subPath: server.toml
        readOnly: true
      - name: data
        mountPath: /var/lib/grdr
      {{- if ne .Values.profile "embedded" }}
      {{- if not (trim .Values.storage.objectStore.bucket) }}
      - name: object-store-data
        mountPath: {{ trim .Values.storage.objectStore.dir | quote }}
      {{- end }}
      - name: outbox-key
        mountPath: /etc/grdr/secrets/outbox-key
        subPath: key
        readOnly: true
      {{- end }}
      - name: tmp
        mountPath: /tmp
      {{- if (trim .Values.secrets.privateCAConfigMap) }}
      - name: private-ca
        mountPath: /etc/grdr/certs/ca.crt
        subPath: ca.crt
        readOnly: true
      {{- end }}
      - name: server-tls
        mountPath: /etc/grdr/tls/console/tls.crt
        subPath: tls.crt
        readOnly: true
      - name: server-tls
        mountPath: /etc/grdr/tls/console/tls.key
        subPath: tls.key
        readOnly: true
      {{- if .Values.operator.enabled }}
      - name: operator-tls
        mountPath: /etc/grdr/tls/operator/tls.crt
        subPath: tls.crt
        readOnly: true
      - name: operator-tls
        mountPath: /etc/grdr/tls/operator/tls.key
        subPath: tls.key
        readOnly: true
      {{- if trim .Values.operator.clientCA.existingSecret }}
      - name: operator-client-ca
        mountPath: /etc/grdr/tls/operator-client-ca/ca.crt
        subPath: ca.crt
        readOnly: true
      {{- end }}
      {{- end }}
      {{- if (trim .Values.storage.nats.existingSecret) }}
      - name: nats-secret
        mountPath: /etc/grdr/secrets/nats
        readOnly: true
      {{- end }}
{{- end }}
  - name: schema
    image: {{ include "grdr-server.image" . }}
    imagePullPolicy: {{ .Values.image.pullPolicy }}
    command:
      - "/usr/local/bin/grdr"
      - "server"
      - "migrate"
      - "--schema"
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      runAsNonRoot: true
      runAsUser: {{ .Values.security.runAsUser }}
      capabilities:
        drop: ["ALL"]
    {{- with .Values.preflight.resources }}
    resources:
      {{- toYaml . | nindent 6 }}
    {{- end }}
    {{- if ne .Values.profile "embedded" }}
    env:
      - name: GRDR_POSTGRES_DSN
        valueFrom:
          secretKeyRef:
            name: {{ trim .Values.storage.database.existingSecret }}
            key: {{ .Values.storage.database.urlKey }}
      - name: GRDR_SCHEMA_POSTGRES_DSN
        valueFrom:
          secretKeyRef:
            name: {{ trim .Values.storage.database.existingSecret }}
            key: {{ trim .Values.storage.database.migrationUrlKey }}
    {{- end }}
    volumeMounts:
      - name: boot-config
        mountPath: /etc/grdr/server.toml
        subPath: server.toml
        readOnly: true
      - name: data
        mountPath: /var/lib/grdr
      - name: tmp
        mountPath: /tmp
      {{- if (trim .Values.secrets.privateCAConfigMap) }}
      - name: private-ca
        mountPath: /etc/grdr/certs/ca.crt
        subPath: ca.crt
        readOnly: true
      {{- end }}
containers:
  - name: grdr-server
    image: {{ include "grdr-server.image" . }}
    imagePullPolicy: {{ .Values.image.pullPolicy }}
    securityContext:
      allowPrivilegeEscalation: false
      readOnlyRootFilesystem: true
      runAsNonRoot: true
      runAsUser: {{ .Values.security.runAsUser }}
      capabilities:
        drop: ["ALL"]
    ports:
      - name: api
        containerPort: {{ .Values.service.targetPort }}
        protocol: TCP
      - name: management
        containerPort: {{ .Values.probes.port }}
        protocol: TCP
      {{- if .Values.operator.enabled }}
      - name: operator
        containerPort: {{ .Values.operator.listenPort }}
        protocol: TCP
      {{- end }}
      {{- if .Values.metrics.enabled }}
      - name: metrics
        containerPort: {{ .Values.metrics.port }}
        protocol: TCP
      {{- end }}
    livenessProbe:
      httpGet:
        path: /livez
        port: management
      initialDelaySeconds: {{ .Values.probes.initialDelaySeconds }}
      periodSeconds: {{ .Values.probes.periodSeconds }}
      timeoutSeconds: {{ .Values.probes.timeoutSeconds }}
      failureThreshold: {{ .Values.probes.failureThreshold }}
    readinessProbe:
      httpGet:
        path: /readyz
        port: management
      initialDelaySeconds: 5
      periodSeconds: 10
      timeoutSeconds: {{ .Values.probes.timeoutSeconds }}
      failureThreshold: {{ .Values.probes.failureThreshold }}
    env:
      {{- include "grdr-server.bootEnv" . | nindent 6 }}
    resources:
      {{- toYaml .Values.resources | nindent 6 }}
    volumeMounts:
      - name: boot-config
        mountPath: /etc/grdr/server.toml
        subPath: server.toml
        readOnly: true
      - name: data
        mountPath: /var/lib/grdr
      {{- if ne .Values.profile "embedded" }}
      {{- if not (trim .Values.storage.objectStore.bucket) }}
      - name: object-store-data
        mountPath: {{ trim .Values.storage.objectStore.dir | quote }}
      {{- end }}
      - name: outbox-key
        mountPath: /etc/grdr/secrets/outbox-key
        subPath: key
        readOnly: true
      {{- end }}
      - name: tmp
        mountPath: /tmp
      {{- if (trim .Values.secrets.privateCAConfigMap) }}
      - name: private-ca
        mountPath: /etc/grdr/certs/ca.crt
        subPath: ca.crt
        readOnly: true
      {{- end }}
      - name: server-tls
        mountPath: /etc/grdr/tls/console/tls.crt
        subPath: tls.crt
        readOnly: true
      - name: server-tls
        mountPath: /etc/grdr/tls/console/tls.key
        subPath: tls.key
        readOnly: true
      {{- if .Values.operator.enabled }}
      - name: operator-tls
        mountPath: /etc/grdr/tls/operator/tls.crt
        subPath: tls.crt
        readOnly: true
      - name: operator-tls
        mountPath: /etc/grdr/tls/operator/tls.key
        subPath: tls.key
        readOnly: true
      {{- if trim .Values.operator.clientCA.existingSecret }}
      - name: operator-client-ca
        mountPath: /etc/grdr/tls/operator-client-ca/ca.crt
        subPath: ca.crt
        readOnly: true
      {{- end }}
      {{- end }}
      {{- if (trim .Values.storage.nats.existingSecret) }}
      - name: nats-secret
        mountPath: /etc/grdr/secrets/nats
        readOnly: true
      {{- end }}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.topologySpreadConstraints }}
topologySpreadConstraints:
  {{- toYaml . | nindent 2 }}
{{- end }}
volumes:
  - name: boot-config
    configMap:
      name: {{ include "grdr-server.fullname" . }}-boot
  - name: tmp
    emptyDir: {}
  {{- if or (ne .Values.profile "embedded") (not .Values.storage.embedded.persistence.enabled) }}
  # For ha/distributed, state_dir holds operator-audit.anchor (and local root.key when no external
  # Keys back end is configured). Production deployments need persistent per-replica storage here;
  # emptyDir loses the anchor across pod restarts.
  - name: data
    emptyDir: {}
  {{- end }}
  {{- if ne .Values.profile "embedded" }}
  {{- if not (trim .Values.storage.objectStore.bucket) }}
  - name: object-store-data
    emptyDir: {}
  {{- end }}
  - name: outbox-key
    secret:
      secretName: {{ default (printf "%s-outbox" .Release.Name) (trim .Values.secrets.outboxExistingSecret) | quote }}
      defaultMode: 0440
  {{- end }}
  {{- if (trim .Values.secrets.privateCAConfigMap) }}
  - name: private-ca
    configMap:
      name: {{ trim .Values.secrets.privateCAConfigMap }}
  {{- end }}
  - name: server-tls
    secret:
      secretName: {{ include "grdr-server.consoleTlsSecret" . | quote }}
      defaultMode: 0440
  {{- if .Values.operator.enabled }}
  - name: operator-tls
    secret:
      secretName: {{ include "grdr-server.operatorTlsSecret" . | quote }}
      defaultMode: 0440
  {{- if trim .Values.operator.clientCA.existingSecret }}
  - name: operator-client-ca
    secret:
      secretName: {{ trim .Values.operator.clientCA.existingSecret | quote }}
      defaultMode: 0440
  {{- end }}
  {{- end }}
  {{- if (trim .Values.storage.nats.existingSecret) }}
  - name: nats-secret
    secret:
      secretName: {{ trim .Values.storage.nats.existingSecret }}
      defaultMode: 0440
      items:
        - key: nats.creds
          path: nats.creds
  {{- end }}
{{- end -}}

{{- define "grdr-server.bootEnv" -}}
- name: GRDR_API_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ trim .Values.existingSecret }}
      key: api-token
- name: GRDR_ENROLL_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ trim .Values.existingSecret }}
      key: enroll-token
{{- if .Values.operator.enabled }}
- name: GRDR_OPERATOR_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ trim .Values.existingSecret }}
      key: operator-token
{{- end }}
{{- if (trim .Values.storage.database.existingSecret) }}
- name: GRDR_POSTGRES_DSN
  valueFrom:
    secretKeyRef:
      name: {{ trim .Values.storage.database.existingSecret }}
      key: {{ .Values.storage.database.urlKey }}
- name: GRDR_OPERATOR_POSTGRES_DSN
  valueFrom:
    secretKeyRef:
      name: {{ trim .Values.storage.database.existingSecret }}
      key: {{ trim .Values.storage.database.operatorUrlKey }}
{{- end }}
{{- if (trim .Values.storage.objectStore.existingSecret) }}
- name: AWS_ACCESS_KEY_ID
  valueFrom:
    secretKeyRef:
      name: {{ trim .Values.storage.objectStore.existingSecret }}
      key: access-key
- name: AWS_SECRET_ACCESS_KEY
  valueFrom:
    secretKeyRef:
      name: {{ trim .Values.storage.objectStore.existingSecret }}
      key: secret-key
- name: AWS_SESSION_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ trim .Values.storage.objectStore.existingSecret }}
      key: session-token
      optional: true
{{- end }}
{{- if (trim .Values.secrets.privateCAConfigMap) }}
- name: SSL_CERT_FILE
  value: "/etc/grdr/certs/ca.crt"
{{- end }}
{{- with .Values.extraEnv }}
{{- toYaml . | nindent 0 }}
{{- end }}
{{- end -}}
