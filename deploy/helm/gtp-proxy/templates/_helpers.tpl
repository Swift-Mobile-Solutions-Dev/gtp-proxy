{{- define "gtp-proxy.name" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "gtp-proxy.selector" -}}
app.kubernetes.io/name: gtp-proxy
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
