package checks.no_long_term_keys

import rego.v1

applies if input.check == "no-long-term-keys"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

key_excepted(user) if {
	some entry in input.expected.key_exceptions
	entry.subject == user.name
	substring(input.collected_at, 0, 10) < entry.expires
}

deny contains msg if {
	applies
	some user in input.users
	user.active_access_keys > 0
	not key_excepted(user)
	msg := with_rule("credentials.access-key-active", sprintf("%s: user %s holds %d active access key(s)", [input.target, user.name, user.active_access_keys]))
}

password_holders contains "root" if input.root.console_password
password_holders contains sprintf("user %s", [user.name]) if {
	some user in input.users
	user.console_password
}

deny contains msg if {
	applies
	some holder in password_holders
	msg := with_rule("credentials.console-password", sprintf("%s: %s has a console password", [input.target, holder]))
}

root_key_source := "the account summary records a root access key" if input.root.access_key_present
else := "the credential report recorded an active root access key" if input.root.active_access_keys > 0

deny contains msg if {
	applies
	source := root_key_source
	msg := with_rule("credentials.root-key", sprintf("%s: %s", [input.target, source]))
}

deny contains msg if {
	applies
	time.parse_rfc3339_ns(input.collected_at) - time.parse_rfc3339_ns(input.generated_at) > 24 * 60 * 60 * 1000000000
	msg := with_rule("credentials.report-stale", sprintf("%s: the credential report is more than 24 hours old", [input.target]))
}
