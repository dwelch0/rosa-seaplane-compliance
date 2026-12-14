package checks.github_branch_protection

import rego.v1

applies if input.check == "github-branch-protection"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

missing_protection if not input.protected
missing_protection if count(input.required_contexts) == 0

review_gate if input.review_gate.github_required_reviews > 0

merge_bot_context_required if input.expected.merge_gate_context in input.required_contexts

review_gate if {
	input.review_gate.merge_bot_requires_labels
	merge_bot_context_required
}

merge_gate_issue := sprintf("%s is not a required status check", [input.expected.merge_gate_context]) if {
	not merge_bot_context_required
} else := sprintf("%s does not require both approval labels", [input.expected.merge_gate_context])

bypass contains "classic protection excludes administrators" if {
	input.protected
	not input.applies_to_admins
}

bypass contains text if {
	some actor in input.bypass_actors
	text := sprintf("ruleset %v allows %v %v to bypass in mode %v", [actor.ruleset, actor.type, actor.id, actor.mode])
}

deny contains msg if {
	applies
	missing_protection
	msg := with_rule("branch-protection.missing", sprintf("Branch %s lacks protection or required status checks", [input.branch]))
}

deny contains msg if {
	applies
	not review_gate
	msg := with_rule("branch-protection.no-review-gate", sprintf("Branch %s lacks required reviews and %s", [input.branch, merge_gate_issue]))
}

deny contains msg if {
	applies
	input.force_push_allowed
	msg := with_rule("branch-protection.force-push", sprintf("Branch %s permits force pushes", [input.branch]))
}

deny contains msg if {
	applies
	some detail in bypass
	msg := with_rule("branch-protection.admin-bypass", sprintf("Branch %s: %s", [input.branch, detail]))
}

deny contains msg if {
	applies
	some context in input.expected.required_contexts
	not context in input.required_contexts
	msg := with_rule("branch-protection.expected-context-missing", sprintf("Branch %s does not require %s", [input.branch, context]))
}
