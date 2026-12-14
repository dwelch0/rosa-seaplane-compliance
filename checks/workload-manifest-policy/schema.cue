import "time"

check: "workload-manifest-policy"
target: #Text
collected_at: time.Time
revision: string & =~"^[0-9a-f]{40}$"
skipped_test_hooks: int & >=0
discovery: [#Discovery, ...#Discovery]
renders: [...#Render]
workloads: [...#Workload]
roles: [...#Role]
delivery_ui: [...#DeliveryUI]
dashboard_ui: [...#DashboardUI]
expected: {exceptions: [...#Text], provenance: #Provenance}

#Text: string & !=""
#Discovery: {root: #Text, charts: [...#Text]}
#Render: {chart: #Text, reference: #Text, ui: null | "argocd" | "grafana", ui_count: int & >=0}
#Identity: {chart: #Text, subject: #Text}
#Workload: {
	#Identity
	host_namespaces: {network: bool, pid: bool, ipc: bool}
	host_paths: [...#Text]
	run_as_non_root: bool | null
	containers: [#Container, ...#Container]
}
#Container: {
	name: #Text
	privileged: bool
	allow_privilege_escalation: bool | null
	run_as_non_root: bool | null
	capabilities_added: [...#Text]
}
#Role: {#Identity, rules: [...#Permission]}
#Permission: {
	apiGroups: [...string]
	resources: [...#Text]
	verbs: [...#Text]
	nonResourceURLs: [...#Text]
}
#DeliveryUI: {#Identity, admin_enabled: bool, default_role: string}
#DashboardUI: {#Identity, anonymous_enabled: bool, anonymous_role: #Text, login_form_disabled: bool}
#Provenance: {local: true, file: #Text} | {
	repository: #Text
	path: #Text
	branch: #Text
	revision: #Text
	blob: #Text
}
