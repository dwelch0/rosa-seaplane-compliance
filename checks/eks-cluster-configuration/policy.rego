package checks.eks_cluster_configuration

import rego.v1

applies if input.check == "eks-cluster-configuration"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

admin_policy(arn) if regex.match(
	"^arn:aws[a-z-]*:eks::aws:cluster-access-policy/(AmazonEKSAdminPolicy|AmazonEKSClusterAdminPolicy)$",
	arn,
)

insight_name(insight) := sprintf("%s: %s %s (%s)", [input.target, insight.category, insight.name, insight.id])

age_hours(timestamp) := (time.parse_rfc3339_ns(input.collected_at) - time.parse_rfc3339_ns(timestamp)) / time.parse_duration_ns("1h")

fresh(insight) if {
	hours := age_hours(insight.refreshed_at)
	hours >= 0
	hours <= input.expected.refresh_hours
}

deny contains msg if {
	applies
	input.authentication_mode != "API"
	msg := with_rule("eks-config.auth-mode", sprintf("%s: authentication mode is %s", [input.target, input.authentication_mode]))
}

deny contains msg if {
	applies
	some grant in input.access_policies
	grant.scope.type == "cluster"
	admin_policy(grant.policy_arn)
	not grant.principal in input.expected.cluster_admins
	msg := with_rule("eks-config.cluster-admin-unapproved", sprintf("%s: %s holds %s at cluster scope", [
		input.target, grant.principal, grant.policy_arn,
	]))
}

deny contains msg if {
	applies
	some insight in input.insights
	insight.status == "ERROR"
	msg := with_rule("eks-config.insight-error", sprintf("%s reports an error", [insight_name(insight)]))
}

deny contains msg if {
	applies
	some insight in input.insights
	insight.status == "WARNING"
	age_hours(insight.transitioned_at) > 24 * input.expected.warning_days
	msg := with_rule("eks-config.insight-warning-overdue", sprintf("%s has warned since %s", [
		insight_name(insight), insight.transitioned_at,
	]))
}

deny contains msg if {
	applies
	some insight in input.insights
	insight.status != "UNKNOWN"
	not fresh(insight)
	msg := with_rule("eks-config.insights-stale", sprintf("%s last reported refresh %s", [
		insight_name(insight), insight.refreshed_at,
	]))
}

deny contains msg if {
	applies
	some insight in input.insights
	insight.status == "UNKNOWN"
	msg := with_rule("eks-config.insights-unassessed", sprintf("%s is unassessed", [insight_name(insight)]))
}

deny contains msg if {
	applies
	count(input.insights) == 0
	msg := with_rule("eks-config.insights-unassessed", sprintf("%s: no published insights", [input.target]))
}
