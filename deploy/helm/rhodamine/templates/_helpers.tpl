{{/* The argument of each template is a list: the root context and the name of the component. */}}
{{- define "rhodamine.selector" -}}
app.kubernetes.io/name: rhodamine
app.kubernetes.io/component: {{ index . 1 }}
{{- end }}

{{- define "rhodamine.labels" -}}
{{ include "rhodamine.selector" . }}
app.kubernetes.io/version: {{ (index . 0).Chart.AppVersion | quote }}
{{- end }}

{{- define "rhodamine.image" -}}
{{- $root := index . 0 -}}
{{- $image := $root.Values.image -}}
{{- $digest := index $image.digests (index . 1) -}}
image: {{ $image.repository }}/{{ index . 1 }}{{ if $digest }}@{{ $digest }}{{ else }}:{{ $image.tag | default $root.Chart.AppVersion }}{{ end }}
imagePullPolicy: {{ $image.pullPolicy }}
{{- end }}

{{- define "rhodamine.restricted" -}}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  capabilities: {drop: [ALL]}
  seccompProfile: {type: RuntimeDefault}
{{- end }}

{{/* A Service can give the address of a pod for a short time after the deletion of the pod.
Kubernetes 1.29 rejects this handler. */}}
{{- define "rhodamine.preStop" -}}
{{- if semverCompare ">=1.30.0-0" .Capabilities.KubeVersion.Version -}}
lifecycle:
  preStop: {sleep: {seconds: 5}}
{{- end }}
{{- end }}

{{/* Flags, mounts, and volumes of a client of the controller. */}}
{{- define "rhodamine.clientArgs" -}}
- --controller-address=controller.{{ .Release.Namespace }}.svc:9443
{{- if .Values.spiffe.enabled }}
- --spiffe-socket=/run/spiffe/spire-agent.sock
- --controller-spiffe-id=spiffe://{{ .Values.spiffe.trustDomain }}/rhodamine/controller
{{- end }}
{{- end }}

{{- define "rhodamine.clientMounts" -}}
{{- if .Values.spiffe.enabled -}}
- {name: spiffe, mountPath: /run/spiffe, readOnly: true}
{{- else -}}
- {name: ca, mountPath: /etc/rhodamine/ca, readOnly: true}
- {name: token, mountPath: /var/run/secrets/rhodamine, readOnly: true}
{{- end }}
{{- end }}

{{- define "rhodamine.clientVolumes" -}}
{{- if .Values.spiffe.enabled -}}
{{ include "rhodamine.spiffeVolume" . }}
{{- else -}}
# The controller makes this ConfigMap. On the first installation, the pod thus waits
# until the controller operates, and does not block the pods of the node before that.
- name: ca
  configMap: {name: ca}
- name: token
  projected:
    sources:
      - serviceAccountToken: {audience: rhodamine-controller, path: token, expirationSeconds: 3600}
{{- end }}
{{- end }}

{{- define "rhodamine.spiffeVolume" -}}
- name: spiffe
  csi: {driver: csi.spiffe.io, readOnly: true}
{{- end }}

{{- define "rhodamine.pullSecrets" -}}
{{- with .Values.imagePullSecrets }}
imagePullSecrets: {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{- define "rhodamine.spread" -}}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
    labelSelector:
      matchLabels: {{- include "rhodamine.selector" . | nindent 8 }}
{{- end }}
