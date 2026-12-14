package checks.sign_in_paths_restricted

import rego.v1

oidc := {"protocol": "oidc", "name": "example-provider", "issuer": "https://issuer.example.invalid", "client_ids": ["one", "two"]}
saml := {"protocol": "saml", "name": "example-saml", "issuer": "urn:example:saml", "client_ids": []}
issuer := {"issuer": oidc.issuer, "region": "example-region"}
auth := {"type": "authenticate", "issuer": issuer.issuer, "unauthenticated": "authenticate"}
forward := {"type": "forward", "issuer": null, "unauthenticated": null}
redirect := object.union(forward, {"type": "redirect"})
https := {"balancer": "example-balancer", "region": "example-region", "protocol": "HTTPS", "port": 443,
          "rules": [{"name": "default", "actions": [auth, forward]}]}
http := object.union(https, {"protocol": "HTTP", "port": 80, "rules": [{"name": "default", "actions": [redirect]}]})
base := {"check": "sign-in-paths-restricted", "regions": [https.region], "providers": [oidc, saml], "listeners": [http, https],
         "expected": {"providers": [object.union(provider, {"region": null}) | some provider in [oidc, saml]], "issuers": [issuer]}}

rules(overrides) := ids if {
	messages := deny with input as object.union(base, overrides)
	ids := {id | some message in messages; id := regex.find_all_string_submatch_n(`\[rule: (.*)\]$`, message, 1)[0][1]}
}

listener(actions) := object.union(https, {"rules": [{"name": "default", "actions": actions}]})

test_reviewed_providers_and_authenticated_forwarding_pass if {
	rules({}) == set()
	reordered := object.union(oidc, {"client_ids": ["two", "one"]})
	rules({"providers": [reordered]}) == set()
}

test_unapproved_provider_when_missing_or_identity_differs if {
	unlisted := object.union(saml, {"name": "unlisted"})
	issuer_drift := object.union(oidc, {"issuer": "https://other.example.invalid"})
	audience_drift := object.union(oidc, {"client_ids": ["one"]})
	every provider in [unlisted, issuer_drift, audience_drift] {
		rules({"providers": [provider]}) == {"sign-in.unapproved-provider"}
	}
}

test_swapped_saml_metadata_issuer_is_unapproved if {
	changed := object.union(saml, {"issuer": "urn:example:swapped"})
	rules({"providers": [changed]}) == {"sign-in.unapproved-provider"}
}

test_regional_provider_approval_does_not_cover_account_global_identity if {
	regional := object.union(oidc, {"region": https.region})
	expected := object.union(base.expected, {"providers": [regional]})
	rules({"providers": [oidc], "expected": expected}) == {"sign-in.unapproved-provider"}
	global := object.union(expected, {"providers": [object.union(regional, {"region": null})]})
	rules({"providers": [oidc], "expected": global}) == set()
}

test_https_authentication_must_precede_forwarding if {
	every actions in [[forward], [forward, auth]] {
		rules({"listeners": [listener(actions)]}) == {"sign-in.forward-without-auth"}
	}
	rules({"listeners": [listener([auth, forward])]}) == set()
}

test_allow_mode_is_a_violation_even_when_authentication_precedes_forwarding if {
	allow := object.union(auth, {"unauthenticated": "allow"})
	rules({"listeners": [listener([allow, forward])]}) == {"sign-in.unauthenticated-allowed"}
	rules({"listeners": [listener([object.union(auth, {"unauthenticated": "deny"}), forward])]}) == set()
}

test_issuer_matching_is_independent_of_authentication_order if {
	other_region := object.union(issuer, {"region": "different-region"})
	expected := object.union(base.expected, {"issuers": [other_region]})
	rules({"expected": expected}) == {"sign-in.unapproved-issuer"}
	global := object.union(base.expected, {"issuers": [object.union(issuer, {"region": null})]})
	rules({"expected": global}) == set()
}

test_http_forwarding_is_a_violation_and_redirects_pass if {
	bypass := object.union(http, {"rules": [{"name": "default", "actions": [forward]}]})
	rules({"listeners": [bypass]}) == {"sign-in.http-forward"}
	rules({"listeners": [http]}) == set()
}

test_undeclared_listener_is_evaluated_even_without_provider_inventory if {
	none := {"providers": [], "issuers": []}
	rules({"providers": [], "expected": none, "listeners": [listener([forward])]}) == {"sign-in.forward-without-auth"}
}
