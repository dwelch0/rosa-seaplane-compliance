package checks.workload_manifest_policy

import rego.v1

applies if input.check == "workload-manifest-policy"

with_rule(id, resource, detail) := {
	"subject": sprintf("%s:%s", [id, resource.subject]),
	"message": sprintf("%s at %s in %s: %s [rule: %s]", [resource.subject, input.revision, resource.chart, detail, id]),
}

excepted(subject) if {
	some pattern in input.expected.exceptions
	glob.match(pattern, [":", "/"], subject)
}

containers contains [workload, container] if {
	some workload in input.workloads
	some container in workload.containers
}

findings contains with_rule("workload.privileged", workload, sprintf("%s is privileged", [container.name])) if {
	some [workload, container] in containers
	container.privileged
}

findings contains with_rule("workload.host-namespace", workload, sprintf("uses the host %s namespace", [namespace])) if {
	some workload in input.workloads
	some namespace, shared in workload.host_namespaces
	shared
}

findings contains with_rule("workload.host-path", workload, sprintf("mounts host volume %s", [volume])) if {
	some workload in input.workloads
	some volume in workload.host_paths
}

findings contains with_rule("workload.privilege-escalation", workload, sprintf("%s allows privilege escalation", [container.name])) if {
	some [workload, container] in containers
	container.allow_privilege_escalation != false
}

non_root(_, container) if container.run_as_non_root == true
non_root(workload, container) if {
	container.run_as_non_root == null
	workload.run_as_non_root == true
}

findings contains with_rule("workload.run-as-root", workload, sprintf("%s lacks a non-root requirement", [container.name])) if {
	some [workload, container] in containers
	not non_root(workload, container)
}

findings contains with_rule("workload.capabilities", workload, sprintf("%s adds capability %s", [container.name, capability])) if {
	some [workload, container] in containers
	some capability in container.capabilities_added
	trim_prefix(capability, "CAP_") != "NET_BIND_SERVICE"
}

findings contains with_rule("rbac.wildcard", role, "uses wildcard permissions") if {
	some role in input.roles
	some rule in role.rules
	some permissions in rule
	some permission in permissions
	contains(permission, "*")
}

findings contains with_rule("ui.argocd-admin-enabled", ui, sprintf("built-in administrator is enabled (default role %q)", [ui.default_role])) if {
	some ui in input.delivery_ui
	ui.admin_enabled
}

findings contains with_rule("ui.grafana-anonymous-role", ui, sprintf("anonymous role is %s", [ui.anonymous_role])) if {
	some ui in input.dashboard_ui
	ui.anonymous_enabled
	ui.anonymous_role != "Viewer"
}

findings contains with_rule("ui.grafana-login-form", ui, "login form is enabled") if {
	some ui in input.dashboard_ui
	not ui.login_form_disabled
}

deny contains msg if {
	applies
	some finding in findings
	not excepted(finding.subject)
	msg := finding.message
}

coverage contains sprintf("No chart directories in %s", [source.root]) if {
	some source in input.discovery
	count(source.charts) == 0
}

coverage contains sprintf("Discovered chart %s has no declared render", [chart]) if {
	some source in input.discovery
	some chart in source.charts
	not chart in {render.chart | some render in input.renders}
}

coverage contains sprintf("%s rendered no %s configuration", [render.reference, render.ui]) if {
	some render in input.renders
	render.ui != null
	render.ui_count == 0
}

deny contains msg if {
	applies
	some detail in coverage
	msg := sprintf("%s at %s [rule: workload.coverage]", [detail, input.revision])
}
