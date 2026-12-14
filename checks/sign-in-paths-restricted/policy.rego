package checks.sign_in_paths_restricted

import rego.v1

applies if input.check == "sign-in-paths-restricted"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

provider_approved(provider) if {
	some entry in input.expected.providers
	entry.region == null
	entry.protocol == provider.protocol
	entry.name == provider.name
	entry.issuer == provider.issuer
	{client | some client in entry.client_ids} == {client | some client in provider.client_ids}
}

issuer_approved(issuer, region) if {
	some entry in input.expected.issuers
	entry.region in {null, region}
	entry.issuer == issuer
}

authentication(action) if action.type == "authenticate"

authenticated_before(actions, forward) if {
	some action in array.slice(actions, 0, forward)
	authentication(action)
}

label(listener, rule) := sprintf("%s: %s %s:%d rule %s", [
	listener.region, listener.balancer, listener.protocol, listener.port, rule.name,
])

deny contains msg if {
	applies
	some provider in input.providers
	not provider_approved(provider)
	msg := with_rule("sign-in.unapproved-provider", sprintf("%s provider %s (%s)", [provider.protocol, provider.name, provider.issuer]))
}

deny contains msg if {
	applies
	some listener in input.listeners
	listener.protocol == "HTTPS"
	some rule in listener.rules
	some index, action in rule.actions
	action.type == "forward"
	not authenticated_before(rule.actions, index)
	msg := with_rule("sign-in.forward-without-auth", label(listener, rule))
}

deny contains msg if {
	applies
	some listener in input.listeners
	some rule in listener.rules
	some action in rule.actions
	action.unauthenticated == "allow"
	msg := with_rule("sign-in.unauthenticated-allowed", label(listener, rule))
}

deny contains msg if {
	applies
	some listener in input.listeners
	some rule in listener.rules
	some action in rule.actions
	authentication(action)
	not issuer_approved(action.issuer, listener.region)
	msg := with_rule("sign-in.unapproved-issuer", sprintf("%s uses %s", [label(listener, rule), action.issuer]))
}

deny contains msg if {
	applies
	some listener in input.listeners
	listener.protocol == "HTTP"
	some rule in listener.rules
	some action in rule.actions
	action.type == "forward"
	msg := with_rule("sign-in.http-forward", label(listener, rule))
}
