package checks.running_images

import rego.v1

applies if input.check == "running-images"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

excepted(reference) if {
	some entry in input.expected.exceptions
	substring(input.collected_at, 0, 10) < entry.expires
	glob.match(entry.subject, [":", "/"], reference)
}

registry_host(reference) := host if {
	parts := split(reference, "/")
	count(parts) > 1
	host := parts[0]
	regex.match(`^localhost$|[.:]`, host)
} else := "docker.io"

approved(host) if host in input.expected.registry_hosts

approved(host) if host == input.expected.private_registry.host

unresolved(host) if {
	input.expected.private_registry.host == null
	split(host, ".")[3] == input.expected.private_registry.region
	regex.match(`^[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com$`, host)
}

digest_only(reference) if regex.match(`^sha256:[a-f0-9]{64}$`, reference)

deny contains msg if {
	applies
	some image in input.images
	some reference in {image.reference, image.image}
	reference != ""
	not digest_only(reference)
	host := registry_host(reference)
	not unresolved(host)
	not approved(host)
	not excepted(reference)
	msg := with_rule("images.unapproved-registry", sprintf("%s container reference %s uses %s (%d observations)", [image.kind, reference, host, image.count]))
}

deny contains msg if {
	applies
	some image in input.images
	image.reference != ""
	not regex.match(`^[^@]+@sha256:[a-f0-9]{64}$`, image.reference)
	not excepted(image.reference)
	msg := with_rule("images.unpinned", sprintf("%s container reference %s lacks a SHA-256 digest (%d observations)", [image.kind, image.reference, image.count]))
}

deny contains with_rule("images.coverage", reason) if {
	applies
	some reason in input.incomplete
}
