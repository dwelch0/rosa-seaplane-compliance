package checks.merges_approved

import rego.v1

applies if input.check == "merges-approved"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

eligible(login, author) if {
	login != author
	not login in input.expected.automation.known_bots
}

reviewer(pr, login) if {
	some review in pr.reviews
	review.reviewer == login
	review.state == "approved"
	review.commit == pr.head
	review.human
	review.could_push
}

reviewer(pr, login) if {
	pr.label_approval.review_labeler == input.expected.labeler
	pr.label_approval.approval_labeler == input.expected.labeler
	login in pr.label_approval.reviewers
}

approved(pr) if {
	reviewers := [review.reviewer | some review in pr.reviews]
	some login in array.concat(reviewers, pr.label_approval.reviewers)
	reviewer(pr, login)
	eligible(login, pr.author)
}

approved(pr) if {
	input.expected.automation.exemption_approved
	pr.author in input.expected.automation.bots
}

approval_failure(pr) := "labels applied by the wrong actor" if {
	some labeler in [pr.label_approval.review_labeler, pr.label_approval.approval_labeler]
	labeler != ""
	labeler != input.expected.labeler
} else := "self-approval" if reviewer(pr, pr.author)
else := "no eligible review"

passing(pr, name) if {
	some status in pr.statuses
	status.context == name
	status.state == "success"
}

deny contains msg if {
	applies
	some sha in input.direct_pushes
	msg := with_rule("merge-review.direct-push", sprintf("Commit %s on %s has no matching merged pull request", [sha, input.branch]))
}

deny contains msg if {
	applies
	some pr in input.pull_requests
	pr.approvals_complete
	not approved(pr)
	msg := with_rule("merge-review.no-approval", sprintf("PR #%v merged by %s at %s: %s", [pr.number, pr.merged_by, pr.merged_at, approval_failure(pr)]))
}

deny contains msg if {
	applies
	some pr in input.pull_requests
	pr.statuses_readable
	some name in input.required_contexts
	not passing(pr, name)
	msg := with_rule("merge-review.required-check-not-passing", sprintf("PR #%v lacked a successful %s result at merge time", [pr.number, name]))
}

deny contains msg if {
	applies
	some reason in input.incomplete
	msg := with_rule("merge-review.incomplete", reason)
}
