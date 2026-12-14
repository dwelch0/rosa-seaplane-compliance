package checks.workload_manifest_policy

import rego.v1

identity := {"chart": "charts/example", "subject": "DaemonSet/example/agent"}
container := {"name": "worker", "privileged": false, "allow_privilege_escalation": false,
	"run_as_non_root": null, "capabilities_added": ["NET_BIND_SERVICE"]}
workload := object.union(identity, {"run_as_non_root": true, "host_paths": [],
	"host_namespaces": {"network": false, "pid": false, "ipc": false}, "containers": [container]})
role := object.union(identity, {"subject": "ClusterRole/-/agent",
	"rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"], "nonResourceURLs": []}]})
delivery := object.union(identity, {"subject": "ConfigMap/example/argocd-cm", "admin_enabled": false, "default_role": ""})
dashboard := object.union(identity, {"subject": "ConfigMap/example/grafana", "anonymous_enabled": true,
	"anonymous_role": "Viewer", "login_form_disabled": true})
discovery := [{"root": "charts/*", "charts": ["charts/example"]}]
render := {"chart": "charts/example", "reference": "charts/example", "ui": null, "ui_count": 0}
base := {"check": "workload-manifest-policy", "revision": "example-revision", "workloads": [workload],
	"roles": [role], "delivery_ui": [delivery], "dashboard_ui": [dashboard], "expected": {"exceptions": []},
	"discovery": discovery, "renders": [render]}

rules(overrides) := ids if {
	denials := deny with input as object.union(base, overrides)
	ids := {regex.find_all_string_submatch_n(`\[rule: (.*)\]$`, message, 1)[0][1] | some message in denials}
}

workload_rules(overrides) := rules({"workloads": [object.union(workload, overrides)]})
container_rules(overrides) := workload_rules({"containers": [object.union(container, overrides)]})

test_restricted_workload_and_interfaces_pass if rules({}) == set()

test_privileged_container if {
	container_rules({"privileged": true}) == {"workload.privileged"}
	container_rules({"privileged": false}) == set()
}

test_host_namespace_at_workload_level if {
	every name in ["network", "pid", "ipc"] {
		modified := object.union(workload.host_namespaces, {name: true})
		workload_rules({"host_namespaces": modified}) == {"workload.host-namespace"}
	}
	workload_rules({"host_namespaces": workload.host_namespaces}) == set()
}

test_host_path if {
	workload_rules({"host_paths": ["host"]}) == {"workload.host-path"}
	workload_rules({"host_paths": []}) == set()
}

test_missing_or_enabled_escalation if {
	every allowed in [null, true] {
		container_rules({"allow_privilege_escalation": allowed}) == {"workload.privilege-escalation"}
	}
	container_rules({"allow_privilege_escalation": false}) == set()
}

test_non_root_needs_an_effective_true_setting if {
	workload_rules({"run_as_non_root": null}) == {"workload.run-as-root"}
	container_rules({"run_as_non_root": false}) == {"workload.run-as-root"}
	workload_rules({"run_as_non_root": null, "containers": [object.union(container, {"run_as_non_root": true})]}) == set()
}

test_capabilities_beyond_net_bind_service if {
	container_rules({"capabilities_added": ["NET_ADMIN", "NET_BIND_SERVICE"]}) == {"workload.capabilities"}
	container_rules({"capabilities_added": ["NET_BIND_SERVICE", "CAP_NET_BIND_SERVICE"]}) == set()
}

test_wildcards_anywhere_in_role_permissions if {
	every field in ["apiGroups", "resources", "verbs", "nonResourceURLs"] {
		permissions := object.union(role.rules[0], {field: ["*"]})
		rules({"roles": [object.union(role, {"rules": [permissions]})]}) == {"rbac.wildcard"}
	}
	rules({"roles": [role]}) == set()
}

test_reports_one_wildcard_denial_per_role if {
	unsafe := object.union(role, {"rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]})
	found := deny with input as object.union(base, {"roles": [unsafe]})
	count(found) == 1
}

test_missing_chart_or_marked_ui_is_incomplete if {
	rules({"discovery": [{"root": "charts/*", "charts": ["charts/example", "charts/new"]}]}) == {"workload.coverage"}
	rules({"discovery": [{"root": "charts/*", "charts": []}]}) == {"workload.coverage"}
	every ui in ["argocd", "grafana"] {
		marked := object.union(render, {"ui": ui})
		rules({"renders": [marked]}) == {"workload.coverage"}
		rules({"renders": [object.union(marked, {"ui_count": 1})]}) == set()
	}
}

test_delivery_administrator if {
	rules({"delivery_ui": [object.union(delivery, {"admin_enabled": true})]}) == {"ui.argocd-admin-enabled"}
	rules({"delivery_ui": [delivery]}) == set()
}

test_grafana_anonymous_roles_above_viewer if {
	admin := object.union(dashboard, {"anonymous_role": "Admin"})
	rules({"dashboard_ui": [admin]}) == {"ui.grafana-anonymous-role"}
	rules({"dashboard_ui": [object.union(admin, {"anonymous_enabled": false})]}) == set()
	rules({"dashboard_ui": [dashboard]}) == set()
}

test_grafana_login_form_flag if {
	rules({"dashboard_ui": [object.union(dashboard, {"login_form_disabled": false})]}) == {"ui.grafana-login-form"}
	rules({"dashboard_ui": [dashboard]}) == set()
}

test_exception_targets_one_rule_and_resource if {
	unsafe := object.union(workload, {"host_paths": ["host"], "host_namespaces": {"network": true}})
	rules({"workloads": [unsafe], "expected": {"exceptions": ["workload.host-path:DaemonSet/example/*"]}}) ==
		{"workload.host-namespace"}
	rules({"workloads": [unsafe], "expected": {"exceptions": ["workload.host-path:DaemonSet/other/*"]}}) ==
		{"workload.host-namespace", "workload.host-path"}
}

test_workload_exception_cannot_cross_resource_segments if {
	unsafe := object.union(workload, {"host_paths": ["host"]})
	rules({"workloads": [unsafe], "expected": {"exceptions": ["workload.host-path:DaemonSet/*"]}}) ==
		{"workload.host-path"}
}
