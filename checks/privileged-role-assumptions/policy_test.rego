package checks.privileged_role_assumptions

import rego.v1

event := {
	"role": "reviewed", "caller": "identity/team/automation", "caller_type": "AssumedRole",
	"source_identity": null, "duration_seconds": 3600, "region": "eu-west-1",
	"time": "2026-10-01T04:05:06Z", "event_id": "event-1",
}
approval := {"role": event.role, "region": null, "callers": ["identity/team/*"], "session_limit_seconds": 3600}
grant := {"effect": "Allow", "actions": ["*"], "action_count": 1, "not_action": false, "resources": ["*"], "not_resource": false, "conditional": false}

base := {
	"check": "privileged-role-assumptions",
	"target": "example",
	"roles": {"reviewed": {"arn": "example-role", "policy_ids": ["policy"]}},
	"policies": {"policy": [grant]},
	"assumptions": [event],
	"incomplete": [],
	"expected": {"approved": [approval], "threshold_seconds": 3600},
}

case(observation, approvals, gaps) := object.union(base, {
	"assumptions": [observation],
	"incomplete": gaps,
	"expected": object.union(base.expected, {"approved": approvals}),
})

test_matching_caller_at_the_limit_passes if {
	count(deny) == 0 with input as base
}

test_empty_approval_list_keeps_discovered_assumptions_as_violations if {
	evidence := case(event, [], [])
	denials := deny with input as evidence
	count(denials) == 1
	some msg in denials
	endswith(msg, "[rule: assumptions.unapproved-caller]")
}

test_caller_for_different_region_or_role_is_unapproved if {
	regional := object.union(approval, {"region": "eu-west-2"})
	other := object.union(approval, {"role": "other"})
	evidence := case(event, [regional, other], [])
	denials := deny with input as evidence
	count(denials) == 1
	some msg in denials
	endswith(msg, "[rule: assumptions.unapproved-caller]")
}

test_non_privileged_searched_role_is_not_flagged if {
	ordinary := object.union(grant, {"actions": ["s3:*"]})
	evidence := object.union(case(event, [], []), {"policies": {"policy": [ordinary]}})
	count(deny) == 0 with input as evidence
}

test_normalized_federation_caller_can_match_an_approval if {
	federated := object.union(event, {"caller": "SAMLUser:provider.example.test:synthetic-user", "caller_type": "SAMLUser"})
	entry := object.union(approval, {"callers": ["SAMLUser:provider.example.test:*"]})
	count(deny) == 0 with input as case(federated, [entry], [])
}

test_caller_wildcard_does_not_cross_arn_segments if {
	entry := object.union(approval, {"callers": ["arn:aws:sts::example:assumed-role/team/*"]})
	local_session := object.union(event, {"caller": "arn:aws:sts::example:assumed-role/team/session"})
	count(deny) == 0 with input as case(local_session, [entry], [])
	every caller in ["arn:aws:sts::example:assumed-role/team/other/session", "arn:aws:sts::example:assumed-role/team/other:session"] {
		observation := object.union(event, {"caller": caller})
		denials := deny with input as case(observation, [entry], [])
		some msg in denials
		endswith(msg, "[rule: assumptions.unapproved-caller]")
	}
}

test_global_session_threshold_still_applies_with_larger_approval_limit if {
	long := object.union(event, {"duration_seconds": 3601})
	entry := object.union(approval, {"session_limit_seconds": 7200})
	evidence := case(long, [entry], [])
	denials := deny with input as evidence
	some msg in denials
	endswith(msg, "maximum 3601 seconds (limits [3600]) [rule: assumptions.session-too-long]")
	count(denials) == 1
}

test_stricter_role_limit_applies_if_present if {
	entry := object.union(approval, {"session_limit_seconds": 1800})
	evidence := case(event, [entry], [])
	denials := deny with input as evidence
	some msg in denials
	endswith(msg, "maximum 3600 seconds (limits [1800]) [rule: assumptions.session-too-long]")
	count(denials) == 1
}

test_truncated_lookup_preserves_verified_findings if {
	evidence := case(event, [], ["role lookup truncated"])
	denials := deny with input as evidence
	"role lookup truncated [rule: assumptions.incomplete]" in denials
	some msg in denials
	endswith(msg, "[rule: assumptions.unapproved-caller]")
	count(denials) == 2
}

test_unknown_duration_keeps_caller_finding_without_guessing_length if {
	unknown := object.union(event, {"duration_seconds": null})
	evidence := case(unknown, [], ["CloudTrail omitted issued duration"])
	denials := deny with input as evidence
	"CloudTrail omitted issued duration [rule: assumptions.incomplete]" in denials
	some msg in denials
	endswith(msg, "[rule: assumptions.unapproved-caller]")
	count(denials) == 2
}

test_caller_denials_group_by_role_and_caller_with_time_and_source_identities if {
	first := object.union(event, {"source_identity": "source-a"})
	last := object.union(first, {"event_id": "event-2", "time": "2026-10-01T04:06:06Z", "source_identity": "source-b"})
	unapproved := object.union(base.expected, {"approved": []})
	evidence := object.union(base, {"assumptions": [last, first], "expected": unapproved})
	denials := deny with input as evidence
	count(denials) == 1
	some msg in denials
	contains(msg, "2 session(s)")
	contains(msg, first.time)
	contains(msg, last.time)
	contains(msg, "source-a, source-b")
}
