package checks.no_long_term_keys

import rego.v1

base := {
	"check": "no-long-term-keys",
	"target": "example",
	"collected_at": "2026-10-02T00:00:00Z",
	"generated_at": "2026-10-01T00:00:00Z",
	"root": {"access_key_present": false, "active_access_keys": 0, "console_password": false},
	"users": [{"name": "example-user", "active_access_keys": 0, "console_password": false}],
	"expected": {"key_exceptions": [], "provenance": {"local": true, "file": "exceptions.yaml"}},
}

test_credentials_at_exact_freshness_boundary_pass if {
	count(deny) == 0 with input as base
}

test_access_key_active if {
	user := object.union(base.users[0], {"active_access_keys": 2})
	evidence := object.union(base, {"users": [user]})
	denials := deny with input as evidence
	denials == {"example: user example-user holds 2 active access key(s) [rule: credentials.access-key-active]"}
}

test_console_password_if_enabled if {
	user := object.union(base.users[0], {"console_password": true})
	root := object.union(base.root, {"console_password": true})
	evidence := object.union(base, {"users": [user], "root": root})
	denials := deny with input as evidence
	denials == {
		"example: root has a console password [rule: credentials.console-password]",
		"example: user example-user has a console password [rule: credentials.console-password]",
	}
}

test_account_summary_catches_even_an_inactive_root_key if {
	root := object.union(base.root, {"access_key_present": true})
	evidence := object.union(base, {"root": root})
	denials := deny with input as evidence
	denials == {"example: the account summary records a root access key [rule: credentials.root-key]"}
}

test_report_only_root_key_uses_the_root_rule if {
	root := object.union(base.root, {"active_access_keys": 1})
	evidence := object.union(base, {"root": root})
	denials := deny with input as evidence
	denials == {"example: the credential report recorded an active root access key [rule: credentials.root-key]"}
}

test_root_key_is_reported_once_if_both_sources_agree if {
	root := object.union(base.root, {"access_key_present": true, "active_access_keys": 1})
	evidence := object.union(base, {"root": root})
	denials := deny with input as evidence
	denials == {"example: the account summary records a root access key [rule: credentials.root-key]"}
}

test_stale_report_and_known_credential_are_both_reported if {
	user := object.union(base.users[0], {"active_access_keys": 1})
	evidence := object.union(base, {"users": [user], "generated_at": "2026-09-30T23:59:59Z"})
	denials := deny with input as evidence
	denials == {
		"example: the credential report is more than 24 hours old [rule: credentials.report-stale]",
		"example: user example-user holds 1 active access key(s) [rule: credentials.access-key-active]",
	}
}

test_access_key_exception_applies_until_it_expires if {
	user := object.union(base.users[0], {"active_access_keys": 1})
	exception := {"id": "example-key", "subject": "example-user", "expires": "2026-10-03"}
	evidence := object.union(base, {"users": [user], "expected": {"key_exceptions": [exception]}})
	count(deny) == 0 with input as evidence
	count(deny) == 1 with input as object.union(evidence, {"expected": {"key_exceptions": [object.union(exception, {"expires": "2026-10-02"})]}})
	count(deny) == 1 with input as object.union(evidence, {"expected": {"key_exceptions": [object.union(exception, {"subject": "other-user"})]}})
}
