package checks.aws_manual_changes

import rego.v1

base := {
	"check": "aws-manual-changes",
	"target": "example",
	"incomplete": [],
	"expected": {"automation": []},
}
change := {
	"actor": "iam:role/example-runner",
	"event_source": "iam.amazonaws.com",
	"event_name": "CreateRole",
	"count": 3,
	"first": "2026-10-01T04:30:00Z",
	"last": "2026-10-01T04:30:55Z",
}
approval := {
	"actor": change.actor,
	"region": "eu-west-1",
	"status": "approved",
	"allowed_sensitive_events": ["iam.amazonaws.com:CreateRole"],
}

document(event_row, entries, incomplete) := object.union(base, {
	"scans": [{"region": "eu-west-1", "changes": [event_row]}],
	"expected": {"automation": entries},
	"incomplete": incomplete,
})

test_unreviewed_writer_if_actor_differs if {
	near := object.union(approval, {"actor": "iam:role/example-runner-copy"})
	results := deny with input as document(change, [near], [])
	some msg in results
	endswith(msg, "[rule: cloud-changes.unreviewed-writer]")
}

test_unreviewed_writer_if_region_differs if {
	near := object.union(approval, {"region": "eu-west-2"})
	results := deny with input as document(change, [near], [])
	some msg in results
	endswith(msg, "[rule: cloud-changes.unreviewed-writer]")
}

test_exact_automation_approval if {
	results := deny with input as document(change, [approval], [])
	results == set()
}

test_proposed_actor_does_not_count_as_approved if {
	pending := object.union(approval, {"status": "proposed"})
	observed := deny with input as document(change, [pending], [])
	without := deny with input as document(change, [], [])
	observed == without
	count(observed) == 2
}

test_sensitive_change_if_approved_event_differs if {
	near := object.union(approval, {"allowed_sensitive_events": ["iam.amazonaws.com:CreateUser"]})
	results := deny with input as document(change, [near], [])
	count(results) == 1
	some msg in results
	endswith(msg, "[rule: cloud-changes.sensitive-change]")
	contains(msg, "iam.amazonaws.com:CreateRole 3 time(s)")
}

test_sensitive_change_if_only_event_name_matches if {
	near := object.union(approval, {"allowed_sensitive_events": ["example.amazonaws.com:CreateRole"]})
	results := deny with input as document(change, [near], [])
	some msg in results
	endswith(msg, "[rule: cloud-changes.sensitive-change]")
}

test_matching_ordinary_activity_needs_no_event_permission if {
	ordinary := object.union(change, {"event_source": "ec2.amazonaws.com", "event_name": "CreateTags"})
	global_approval := object.union(approval, {"region": null, "allowed_sensitive_events": []})
	results := deny with input as document(ordinary, [global_approval], [])
	results == set()
}

test_aws_service_can_make_ordinary_changes if {
	ordinary := object.union(change, {
		"actor": "aws-service:ec2.amazonaws.com",
		"event_source": "ec2.amazonaws.com",
		"event_name": "CreateTags",
	})
	results := deny with input as document(ordinary, [], [])
	results == set()
}

test_aws_service_needs_sensitive_event_permission if {
	service_change := object.union(change, {"actor": "aws-service:ec2.amazonaws.com"})
	results := deny with input as document(service_change, [], [])
	count(results) == 1
	some msg in results
	endswith(msg, "[rule: cloud-changes.sensitive-change]")
}

test_aws_service_exact_sensitive_approval if {
	service_change := object.union(change, {"actor": "aws-service:ec2.amazonaws.com"})
	exact := object.union(approval, {"actor": service_change.actor, "region": null})
	results := deny with input as document(service_change, [exact], [])
	results == set()
}

test_incomplete_preserves_violations if {
	results := deny with input as document(change, [], ["region reached its page limit"])
	count(results) == 3
	some msg in results
	endswith(msg, "[rule: cloud-changes.incomplete]")
}
