package checks.eks_cluster_configuration

import rego.v1

insight := {
	"id": "insight-example", "name": "Node versions", "category": "UPGRADE_READINESS",
	"status": "PASSING", "refreshed_at": "2026-03-01T03:00:00Z", "transitioned_at": "2026-02-01T04:00:00Z",
}
base := {
	"check": "eks-cluster-configuration", "target": "example", "collected_at": "2026-03-01T04:00:00Z",
	"authentication_mode": "API", "access_policies": [], "insights": [insight],
	"expected": {"cluster_admins": [], "warning_days": 30, "refresh_hours": 48},
}

grant := {
	"principal": "example-operator",
	"policy_arn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy",
	"scope": {"type": "cluster", "namespaces": []},
}

result(overrides) := found if {
	found := deny with input as object.union(base, overrides)
}

has(result, rule) if {
	some message in result
	endswith(message, sprintf("[rule: %s]", [rule]))
}

test_api_mode_passes if {
	count(result({})) == 0
}

test_both_config_map_modes_fail if {
	every mode in ["CONFIG_MAP", "API_AND_CONFIG_MAP"] {
		has(result({"authentication_mode": mode}), "eks-config.auth-mode")
	}
	not has(result({}), "eks-config.auth-mode")
}

test_cluster_scoped_admin_policies_need_approval if {
	other := object.union(grant, {"policy_arn": "arn:aws-cn:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy"})
	every candidate in [grant, other] {
		denials := result({"access_policies": [candidate]})
		has(denials, "eks-config.cluster-admin-unapproved")
	}
	approved := object.union(base.expected, {"cluster_admins": [grant.principal]})
	denials := result({"access_policies": [grant], "expected": approved})
	not has(denials, "eks-config.cluster-admin-unapproved")
}

test_namespace_or_non_admin_policies_do_not_trigger_cluster_admin_rule if {
	namespace := object.union(grant, {"scope": {"type": "namespace", "namespaces": ["example"]}})
	view := object.union(grant, {"policy_arn": "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"})
	not has(result({"access_policies": [namespace, view]}), "eks-config.cluster-admin-unapproved")
}

test_error_is_retained_even_when_insight_is_stale if {
	stale := object.union(insight, {"status": "ERROR", "refreshed_at": "2026-02-26T04:00:00Z"})
	denials := result({"insights": [stale]})
	has(denials, "eks-config.insight-error")
	has(denials, "eks-config.insights-stale")
	not has(result({}), "eks-config.insight-error")
}

test_warning_uses_expected_period_and_last_transition if {
	recent := object.union(insight, {"status": "WARNING", "transitioned_at": "2026-02-01T04:00:00Z"})
	old := object.union(recent, {"transitioned_at": "2026-01-25T04:00:00Z"})
	has(result({"insights": [old]}), "eks-config.insight-warning-overdue")
	not has(result({"insights": [recent]}), "eks-config.insight-warning-overdue")
	strict := object.union(base.expected, {"warning_days": 27})
	has(result({"insights": [recent], "expected": strict}), "eks-config.insight-warning-overdue")
}

test_refresh_threshold_boundary_and_future_refresh if {
	equal := object.union(insight, {"refreshed_at": "2026-02-27T04:00:00Z"})
	future := object.union(insight, {"refreshed_at": "2026-03-02T04:00:00Z"})
	not has(result({"insights": [equal]}), "eks-config.insights-stale")
	has(result({"insights": [future]}), "eks-config.insights-stale")
}

test_unknown_insight_does_not_hide_authentication_or_admin_violations if {
	unknown := object.union(insight, {"status": "UNKNOWN", "refreshed_at": null, "transitioned_at": null})
	found := result({"authentication_mode": "CONFIG_MAP", "access_policies": [grant], "insights": [unknown]})
	has(found, "eks-config.auth-mode")
	has(found, "eks-config.cluster-admin-unapproved")
	has(found, "eks-config.insights-unassessed")
	not has(found, "eks-config.insights-stale")
	has(result({"insights": []}), "eks-config.insights-unassessed")
	not has(result({}), "eks-config.insights-unassessed")
}

test_ignores_other_check_input if {
	count(result({"check": "other", "authentication_mode": "CONFIG_MAP", "access_policies": [grant]})) == 0
}
