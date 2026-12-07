{{/* Names */}}
{{- define "pq-doctor.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "pq-doctor.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "pq-doctor.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "pq-doctor.selectorLabels" -}}
app.kubernetes.io/name: {{ include "pq-doctor.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "pq-doctor.labels" -}}
helm.sh/chart: {{ include "pq-doctor.chart" . }}
{{ include "pq-doctor.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{- define "pq-doctor.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "pq-doctor.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "pq-doctor.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) }}
{{- end }}
{{- end }}

{{/* The pod securityContext: on OpenShift the SCC assigns the UID and GID. */}}
{{- define "pq-doctor.podSecurityContext" -}}
{{- $psc := deepCopy .Values.podSecurityContext }}
{{- if .Values.openshift }}
{{- $_ := unset $psc "runAsUser" }}
{{- $_ := unset $psc "runAsGroup" }}
{{- $_ := unset $psc "fsGroup" }}
{{- end }}
{{- toYaml $psc }}
{{- end }}

{{/* Checks on combinations the schema can't express. */}}
{{- define "pq-doctor.validate" -}}
{{- if and .Values.mesh.enabled (eq .Values.mode "daemonset") }}
{{- fail "mesh.enabled needs mode cluster or namespaced: the DaemonSet has no API access" }}
{{- end }}
{{- if .Values.push.enabled }}
{{- if not .Values.push.url }}
{{- fail "push.enabled needs push.url (the server's https:// ingest URL)" }}
{{- end }}
{{- if not .Values.push.tokenSecret.name }}
{{- fail "push.enabled needs push.tokenSecret.name: a Secret holding the token (it is never a chart value)" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Flags every report takes: --asset, --asset-label, --online. A JSON array.
Pass a dict with "root" and "labels" (asset labels).
*/}}
{{- define "pq-doctor.reportFlags" -}}
{{- $v := .root.Values }}
{{- $a := list }}
{{- if and $v.asset (ne $v.mode "daemonset") }}
{{- $a = concat $a (list "--asset" $v.asset) }}
{{- end }}
{{- range $k := keys .labels | sortAlpha }}
{{- $a = concat $a (list "--asset-label" (printf "%s=%v" $k (get $.labels $k))) }}
{{- end }}
{{- if $v.online }}
{{- $a = append $a "--online" }}
{{- end }}
{{- toJson $a }}
{{- end }}

{{/* --json for format json. A JSON array. */}}
{{- define "pq-doctor.formatFlags" -}}
{{- if eq .Values.format "json" }}["--json"]{{ else }}[]{{ end }}
{{- end }}

{{/* `pq-doctor k8s` arguments after the command and output flags. A JSON array. */}}
{{- define "pq-doctor.k8sArgs" -}}
{{- $v := .Values }}
{{- $a := list }}
{{- if eq $v.mode "namespaced" }}
{{- range $v.namespaced.namespaces }}
{{- $a = concat $a (list "--namespace" .) }}
{{- end }}
{{- end }}
{{- $rate := "" }}
{{- if not (kindIs "invalid" $v.rate) }}
{{- $rate = toString $v.rate }}
{{- end }}
{{- if and (eq $rate "") (eq $v.mode "namespaced") }}
{{- $rate = "10" }}
{{- end }}
{{- if $rate }}
{{- $a = concat $a (list "--rate" $rate) }}
{{- end }}
{{- $a = concat $a (include "pq-doctor.reportFlags" (dict "root" . "labels" $v.assetLabels) | fromJsonArray) }}
{{- $a = concat $a $v.extraArgs }}
{{- toJson $a }}
{{- end }}

{{/* `pq-doctor mesh` arguments after the command and output flags. A JSON array. */}}
{{- define "pq-doctor.meshArgs" -}}
{{- $v := .Values }}
{{- $a := list }}
{{- /* pq-doctor's own default needs no flags (as the manifest). */}}
{{- if ne (toJson $v.mesh.namespaces) (toJson (list "istio-system" "linkerd" "consul")) }}
{{- range $v.mesh.namespaces }}
{{- $a = concat $a (list "--namespace" .) }}
{{- end }}
{{- end }}
{{- $a = concat $a (include "pq-doctor.reportFlags" (dict "root" . "labels" $v.assetLabels) | fromJsonArray) }}
{{- $a = concat $a $v.mesh.extraArgs }}
{{- toJson $a }}
{{- end }}

{{/*
`pq-doctor scan` (or `push`, which scans) on a node. A JSON array.
*/}}
{{- define "pq-doctor.nodeArgs" -}}
{{- $v := .Values }}
{{- $a := list }}
{{- if $v.push.enabled }}
{{- $a = concat $a (include "pq-doctor.pushArgs" . | fromJsonArray) }}
{{- else }}
{{- $a = list "scan" }}
{{- end }}
{{- $a = concat $a (include "pq-doctor.formatFlags" . | fromJsonArray) }}
{{- if $v.daemonset.hostEtc.enabled }}
{{- $a = concat $a (list "--config-root" "/host") }}
{{- end }}
{{- $a = concat $a (list "--asset" "$(NODE_NAME)") }}
{{- $labels := merge (deepCopy $v.assetLabels) $v.daemonset.assetLabels }}
{{- $a = concat $a (include "pq-doctor.reportFlags" (dict "root" . "labels" $labels) | fromJsonArray) }}
{{- $a = concat $a $v.extraArgs }}
{{- toJson $a }}
{{- end }}

{{/* `pq-doctor push <url> [--ca]`. A JSON array. */}}
{{- define "pq-doctor.pushArgs" -}}
{{- $a := list "push" .Values.push.url }}
{{- if .Values.push.ca.configMap }}
{{- $a = concat $a (list "--ca" (printf "/etc/pq-doctor/ca/%s" .Values.push.ca.key)) }}
{{- end }}
{{- toJson $a }}
{{- end }}

{{/* The push token, from a Secret only. */}}
{{- define "pq-doctor.tokenEnv" -}}
- name: PQ_DOCTOR_TOKEN
  valueFrom:
    secretKeyRef:
      name: {{ .Values.push.tokenSecret.name }}
      key: {{ .Values.push.tokenSecret.key }}
{{- end }}

{{/*
A CronJob for a command: dict with "root", "name", "component", "schedule",
"command" (k8s or mesh) and "args" (a JSON array: what follows the command
and its output flags). Without push,
one container prints the report. With push, an init container writes it to
an emptyDir and the push container sends it.
*/}}
{{- define "pq-doctor.cronJob" -}}
{{- $root := .root }}
{{- $v := $root.Values }}
{{- $args := .args | fromJsonArray }}
apiVersion: batch/v1
kind: CronJob
metadata:
  name: {{ .name | trunc 52 | trimSuffix "-" }}
  namespace: {{ $root.Release.Namespace }}
  labels:
    {{- include "pq-doctor.labels" $root | nindent 4 }}
    app.kubernetes.io/component: {{ .component }}
  {{- with $root.Values.commonAnnotations }}
  annotations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
spec:
  schedule: {{ .schedule | quote }}
  {{- with $v.timeZone }}
  timeZone: {{ . | quote }}
  {{- end }}
  suspend: {{ $v.suspend }}
  concurrencyPolicy: {{ $v.concurrencyPolicy }}
  successfulJobsHistoryLimit: {{ $v.successfulJobsHistoryLimit }}
  failedJobsHistoryLimit: {{ $v.failedJobsHistoryLimit }}
  {{- if not (kindIs "invalid" $v.startingDeadlineSeconds) }}
  startingDeadlineSeconds: {{ $v.startingDeadlineSeconds }}
  {{- end }}
  jobTemplate:
    metadata:
      labels:
        {{- include "pq-doctor.labels" $root | nindent 8 }}
        app.kubernetes.io/component: {{ .component }}
    spec:
      backoffLimit: {{ $v.backoffLimit }}
      {{- if not (kindIs "invalid" $v.ttlSecondsAfterFinished) }}
      ttlSecondsAfterFinished: {{ $v.ttlSecondsAfterFinished }}
      {{- end }}
      template:
        metadata:
          labels:
            {{- include "pq-doctor.labels" $root | nindent 12 }}
            app.kubernetes.io/component: {{ .component }}
            {{- with $v.podLabels }}
            {{- toYaml . | nindent 12 }}
            {{- end }}
          {{- with $v.podAnnotations }}
          annotations:
            {{- toYaml . | nindent 12 }}
          {{- end }}
        spec:
          serviceAccountName: {{ include "pq-doctor.serviceAccountName" $root }}
          automountServiceAccountToken: true
          restartPolicy: Never
          {{- with $v.imagePullSecrets }}
          imagePullSecrets:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          {{- with $v.priorityClassName }}
          priorityClassName: {{ . }}
          {{- end }}
          securityContext:
            {{- include "pq-doctor.podSecurityContext" $root | nindent 12 }}
          {{- if $v.push.enabled }}
          initContainers:
            - name: pq-doctor
              image: {{ include "pq-doctor.image" $root }}
              imagePullPolicy: {{ $v.image.pullPolicy }}
              args:
                {{- toYaml (concat (list .command "--json" "--output" "/reports/report.json") $args) | nindent 16 }}
              securityContext:
                {{- toYaml $v.securityContext | nindent 16 }}
              resources:
                {{- toYaml $v.resources | nindent 16 }}
              volumeMounts:
                - name: reports
                  mountPath: /reports
          {{- end }}
          containers:
            {{- if $v.push.enabled }}
            - name: push
              image: {{ include "pq-doctor.image" $root }}
              imagePullPolicy: {{ $v.image.pullPolicy }}
              args:
                {{- toYaml (concat (include "pq-doctor.pushArgs" $root | fromJsonArray) (include "pq-doctor.formatFlags" $root | fromJsonArray) (list "--file" "/reports/report.json")) | nindent 16 }}
              env:
                {{- include "pq-doctor.tokenEnv" $root | nindent 16 }}
              securityContext:
                {{- toYaml $v.securityContext | nindent 16 }}
              resources:
                {{- toYaml $v.resources | nindent 16 }}
              volumeMounts:
                - name: reports
                  mountPath: /reports
                  readOnly: true
                {{- if $v.push.ca.configMap }}
                - name: push-ca
                  mountPath: /etc/pq-doctor/ca
                  readOnly: true
                {{- end }}
            {{- else }}
            - name: pq-doctor
              image: {{ include "pq-doctor.image" $root }}
              imagePullPolicy: {{ $v.image.pullPolicy }}
              args:
                {{- toYaml (concat (list .command) (include "pq-doctor.formatFlags" $root | fromJsonArray) $args) | nindent 16 }}
              securityContext:
                {{- toYaml $v.securityContext | nindent 16 }}
              resources:
                {{- toYaml $v.resources | nindent 16 }}
            {{- end }}
          {{- if $v.push.enabled }}
          volumes:
            - name: reports
              emptyDir:
                sizeLimit: 64Mi
            {{- if $v.push.ca.configMap }}
            - name: push-ca
              configMap:
                name: {{ $v.push.ca.configMap }}
                items:
                  - key: {{ $v.push.ca.key }}
                    path: {{ $v.push.ca.key }}
            {{- end }}
          {{- end }}
          {{- with $v.nodeSelector }}
          nodeSelector:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          {{- with $v.affinity }}
          affinity:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          {{- with $v.tolerations }}
          tolerations:
            {{- toYaml . | nindent 12 }}
          {{- end }}
{{- end }}
