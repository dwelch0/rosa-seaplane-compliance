package checks.merges_approved

import rego.v1

empty_labels := {"reviewers": [], "review_labeler": "", "approval_labeler": ""}

good_review := {"reviewer": "reviewer", "state": "approved", "commit": "current", "human": true, "could_push": true}

merge := {
	"number": 7,
	"author": "author",
	"head": "current",
	"merged_by": "integrator",
	"merged_at": "2026-02-01T10:00:00Z",
	"reviews": [good_review],
	"approvals_complete": true,
	"label_approval": empty_labels,
	"statuses": [{"context": "verify", "state": "success"}],
	"statuses_readable": true,
}

base := {
	"check": "merges-approved",
	"branch": "main",
	"direct_pushes": [],
	"pull_requests": [merge],
	"required_contexts": ["verify"],
	"expected": {"automation": {"exemption_approved": false, "bots": [], "known_bots": ["example"]}, "labeler": "labeler[bot]"},
	"incomplete": [],
}

with_merge(changes) := object.union(base, {"pull_requests": [object.union(merge, changes)]})

rules(evidence) := result if {
	denials := deny with input as evidence
	result := {id |
		some denial in denials
		id := regex.find_all_string_submatch_n(`\[rule: ([^\]]+)\]$`, denial, 1)[0][1]
	}
}

test_direct_push_remains_visible_with_later_approved_merge if {
	rules(base) == set()
	rules(object.union(base, {"direct_pushes": ["first-parent-sha"]})) == {"merge-review.direct-push"}
}

test_missing_approval_and_near_misses if {
	rules(base) == set()
	rules(with_merge({"reviews": []})) == {"merge-review.no-approval"}
	rules(with_merge({"reviews": [object.union(good_review, {"could_push": false})]})) == {"merge-review.no-approval"}
	rules(with_merge({"reviews": [object.union(good_review, {"reviewer": "author"})]})) == {"merge-review.no-approval"}
	rules(with_merge({"reviews": [object.union(good_review, {"reviewer": "example"})]})) == {"merge-review.no-approval"}
}

test_automation_exemption_requires_explicit_approval_for_the_bot if {
	bot := with_merge({"author": "example", "reviews": []})
	listed := object.union(base.expected, {"automation": {"exemption_approved": false, "bots": ["example"], "known_bots": ["example"]}})
	rules(object.union(bot, {"expected": listed})) == {"merge-review.no-approval"}
	approved_bot := object.union(listed, {"automation": object.union(listed.automation, {"exemption_approved": true})})
	rules(object.union(bot, {"expected": approved_bot})) == set()
	other := with_merge({"author": "other", "reviews": []})
	rules(object.union(other, {"expected": approved_bot})) == {"merge-review.no-approval"}
}

test_label_gate_approval_needs_verified_actors_and_independent_lgtm if {
	labels := {"reviewers": ["reviewer"], "review_labeler": "labeler[bot]", "approval_labeler": "labeler[bot]"}
	valid := with_merge({"reviews": [], "label_approval": labels})
	rules(valid) == set()
	wrong := with_merge({"reviews": [], "label_approval": object.union(labels, {"review_labeler": "reviewer"})})
	rules(wrong) == {"merge-review.no-approval"}
	self := with_merge({"reviews": [], "label_approval": object.union(labels, {"reviewers": ["author"]})})
	rules(self) == {"merge-review.no-approval"}
}

test_prow_labeler_and_non_author_lgtm_allow_authors_approve if {
	# The label establishes /approve even when its Prow command came from the author.
	labels := {"reviewers": ["reviewer"], "review_labeler": "labeler[bot]", "approval_labeler": "labeler[bot]"}
	expected := object.union(base.expected, {"labeler": "labeler[bot]"})
	valid := object.union(with_merge({"reviews": [], "label_approval": labels}), {"expected": expected})
	rules(valid) == set()
	wrong := with_merge({"reviews": [], "label_approval": object.union(labels, {"review_labeler": "other[bot]", "approval_labeler": "other[bot]"})})
	denials := deny with input as object.union(wrong, {"expected": expected})
	some msg in denials
	contains(msg, "labels applied by the wrong actor")
}

test_approval_of_an_old_pr_head_does_not_count if {
	stale := with_merge({"head": "current", "reviews": [object.union(good_review, {"commit": "previous"})]})
	rules(stale) == {"merge-review.no-approval"}
}

test_no_approval_distinguishes_self_approval_and_absent_reviews if {
	self := with_merge({"reviews": [object.union(good_review, {"reviewer": "author"})]})
	self_denials := deny with input as self
	some self_msg in self_denials
	contains(self_msg, "self-approval")
	empty_denials := deny with input as with_merge({"reviews": []})
	some empty_msg in empty_denials
	contains(empty_msg, "no eligible review")
}

test_required_check_must_succeed_before_merge if {
	rules(base) == set()
	rules(with_merge({"statuses": [{"context": "verify", "state": "failure"}]})) == {"merge-review.required-check-not-passing"}
	rules(with_merge({"statuses": []})) == {"merge-review.required-check-not-passing"}
}

test_unreadable_statuses_create_incomplete_evidence if {
	rules(base) == set()
	unreadable := with_merge({"statuses": [], "statuses_readable": false})
	rules(object.union(unreadable, {"incomplete": ["status read failed"]})) == {"merge-review.incomplete"}
}

test_incomplete_does_not_hide_unrelated_direct_push if {
	rules(object.union(base, {"incomplete": ["history cap"], "direct_pushes": ["direct-sha"]})) == {"merge-review.direct-push", "merge-review.incomplete"}
}
