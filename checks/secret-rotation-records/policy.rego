package checks.secret_rotation_records

import rego.v1

applies if input.check == "secret-rotation-records"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

scope_matches(secret, record) if {
	record.name == secret.name
	record.region in {null, secret.region}
}

registered(secret) if {
	some record in input.expected.records
	scope_matches(secret, record)
}

deny contains msg if {
	applies
	some secret in input.secrets
	not secret.rotation_enabled
	not registered(secret)
	msg := with_rule("rotation.unregistered", sprintf("%s: %s has no automatic rotation or active record", [secret.region, secret.name]))
}

deny contains msg if {
	applies
	some secret in input.secrets
	not secret.rotation_enabled
	some record in input.expected.records
	record.method == "aws-schedule"
	scope_matches(secret, record)
	msg := with_rule("rotation.schedule-expected", sprintf("%s: %s lacks the automatic schedule in %s", [secret.region, secret.name, record.id]))
}

deny contains msg if {
	applies
	some secret in input.secrets
	some record in input.expected.records
	record.method == "external"
	scope_matches(secret, record)
	time.parse_rfc3339_ns(record.next_due) < time.parse_rfc3339_ns(input.collected_at)
	msg := with_rule("rotation.external-overdue", sprintf("%s: %s was due at %s per %s (%s)", [secret.region, secret.name, record.next_due, record.id, record.reference]))
}

deny contains msg if {
	applies
	some secret in input.secrets
	some record in input.expected.records
	record.method == "external"
	scope_matches(secret, record)
	secret.current_version_id != record.version_id
	msg := with_rule("rotation.external-version-mismatch", sprintf("%s: %s differs from the rotated version in %s (%s)", [secret.region, secret.name, record.id, record.reference]))
}

# A record describes the rotation that created the current version, so its time must
# agree with the version's creation time. A day covers records kept at day precision.
record_tolerance_ns := 24 * 60 * 60 * 1000000000

deny contains msg if {
	applies
	some secret in input.secrets
	some record in input.expected.records
	record.method == "external"
	scope_matches(secret, record)
	secret.current_version_id == record.version_id
	gap := time.parse_rfc3339_ns(record.rotated_at) - time.parse_rfc3339_ns(secret.current_version_created_at)
	abs(gap) > record_tolerance_ns
	msg := with_rule("rotation.external-date-mismatch", sprintf(
		"%s: %s records a rotation at %s but the current version was created at %s (%s, %s)",
		[secret.region, secret.name, record.rotated_at, secret.current_version_created_at, record.id, record.reference],
	))
}
