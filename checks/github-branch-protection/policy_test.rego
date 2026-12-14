package checks.github_branch_protection

import rego.v1

base := {
	"check": "github-branch-protection",
	"branch": "main",
	"protected": true,
	"required_contexts": ["verify"],
	"force_push_allowed": false,
	"applies_to_admins": true,
	"bypass_actors": [],
	"review_gate": {"github_required_reviews": 1, "merge_bot_requires_labels": false},
	"expected": {"required_contexts": ["verify"], "merge_gate_context": "gate"},
}

rules(evidence) := result if {
	denials := deny with input as evidence
	result := {id |
		some denial in denials
		id := regex.find_all_string_submatch_n(`\[rule: ([^\]]+)\]$`, denial, 1)[0][1]
	}
}

test_protection_and_required_statuses_must_exist if {
	rules(base) == set()
	rules(object.union(base, {"protected": false})) == {"branch-protection.missing"}
	no_status := {"required_contexts": [], "expected": object.union(base.expected, {"required_contexts": []})}
	rules(object.union(base, no_status)) == {"branch-protection.missing"}
}

test_label_gate_must_be_enforced if {
	gate := {"github_required_reviews": 0, "merge_bot_requires_labels": true}
	review := object.union(base, {"review_gate": gate})
	rules(review) == {"branch-protection.no-review-gate"}
	rules(object.union(review, {"required_contexts": ["verify", "gate"]})) == set()
}

test_review_gate_uses_observed_contexts_and_explains_missing_tide if {
	gate := {"github_required_reviews": 0, "merge_bot_requires_labels": true}
	expected := object.union(base.expected, {"merge_gate_context": "tide"})
	review := object.union(base, {"review_gate": gate, "expected": expected})
	rules(object.union(review, {"required_contexts": ["verify", "tide"]})) == set()
	denials := deny with input as review
	some msg in denials
	contains(msg, "tide is not a required status check")
}

test_force_pushes_must_be_blocked if {
	rules(base) == set()
	rules(object.union(base, {"force_push_allowed": true})) == {"branch-protection.force-push"}
}

test_admin_and_ruleset_bypass_are_denied if {
	rules(base) == set()
	rules(object.union(base, {"applies_to_admins": false})) == {"branch-protection.admin-bypass"}
	actors := [{"ruleset": 42, "type": "OrganizationAdmin", "id": null, "mode": "always"}]
	rules(object.union(base, {"bypass_actors": actors})) == {"branch-protection.admin-bypass"}
}

test_expected_contexts_must_be_required if {
	rules(base) == set()
	rules(object.union(base, {"required_contexts": ["some-other-check"]})) == {"branch-protection.expected-context-missing"}
}
