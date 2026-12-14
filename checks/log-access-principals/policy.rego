package checks.log_access_principals

import rego.v1

applies if input.check == "log-access-principals"

boundary_allows(principal, _) if principal.boundary == null

boundary_allows(principal, access) if principal.boundary in access.allow

explicitly_denied(principal, access) if {
	some policy in principal.policies
	policy in access.deny
}

explicitly_denied(principal, access) if principal.boundary in access.deny

reads(principal, access) if {
	some policy in principal.policies
	policy in access.allow
	boundary_allows(principal, access)
	not explicitly_denied(principal, access)
}

reviewed_region(scope, _) if scope == null

reviewed_region(scope, region) if scope == region

reviewed(principal, group) if {
	some reader in input.expected.readers
	reader.principal == principal.principal
	reviewed_region(reader.region, group.region)
	group.group in reader.groups
}

deny contains msg if {
	applies
	some principal in input.principals
	some group in input.groups
	not reviewed(principal, group)
	actions := {access.action | some access in group.intersections; reads(principal, access)}
	count(actions) > 0
	msg := sprintf("%s has a policy allowing %s on %s in %s without a reviewed approval [rule: log-access.unapproved-reader]", [
		principal.principal, concat(", ", sort(actions)), group.group, group.region,
	])
}
