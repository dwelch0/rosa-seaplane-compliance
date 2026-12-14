package checks.running_images

import rego.v1

digest := concat("", [piece | some _ in numbers.range(1, 8); piece := "abcdef01"])
pin(reference) := sprintf("%s@sha256:%s", [reference, digest])
ecr_host := sprintf("%s.dkr.ecr.eu-west-1.amazonaws.com", [concat("", [piece | some _ in numbers.range(1, 12); piece := "9"])])
approved_image := pin("quay.io/example/workload")

base := {
	"check": "running-images",
	"target": "example",
	"collected_at": "2026-04-20T05:30:00Z",
	"images": [{"kind": "app", "reference": approved_image, "image": approved_image, "count": 2}],
	"incomplete": [],
	"expected": {"registry_hosts": ["quay.io", "public.ecr.aws"],
		"private_registry": {"host": ecr_host, "region": "eu-west-1"}, "exceptions": []},
}

observe(reference, image) := object.union(base, {
	"images": [object.union(base.images[0], {"reference": reference, "image": image})],
})

test_approved_pinned_reference_has_no_violations if {
	results := deny with input as base
	count(results) == 0
}

test_exact_host_with_digest_is_required if {
	reference := pin("quay.io.example.invalid/project/app")
	doc := observe(reference, reference)
	results := deny with input as doc
	count(results) == 1
	some item in results
	endswith(item, "[rule: images.unapproved-registry]")
}

test_runtime_host_is_compared_separately if {
	doc := observe(approved_image, pin("quay.io:5000/example/workload"))
	results := deny with input as doc
	count(results) == 1
	some item in results
	endswith(item, "[rule: images.unapproved-registry]")
}

test_implicit_docker_registry_is_not_approved if {
	reference := pin("library/example")
	doc := observe(reference, reference)
	results := deny with input as doc
	count(results) == 1
	some item in results
	contains(item, "docker.io")
	endswith(item, "[rule: images.unapproved-registry]")
}

test_declared_tag_is_unpinned_even_when_runtime_reports_digest if {
	doc := observe("quay.io/example/workload:current", approved_image)
	results := deny with input as doc
	count(results) == 1
	some item in results
	endswith(item, "[rule: images.unpinned]")
}

test_short_digest_is_unpinned if {
	doc := observe("quay.io/example/workload@sha256:abcdef01", approved_image)
	results := deny with input as doc
	count(results) == 1
	some item in results
	endswith(item, "[rule: images.unpinned]")
}

test_exact_private_registry_is_approved if {
	reference := pin(sprintf("%s/project/app", [ecr_host]))
	doc := observe(reference, reference)
	results := deny with input as doc
	count(results) == 0
}

test_unresolved_private_registry_preserves_other_findings if {
	reference := pin(sprintf("%s/project/app", [ecr_host]))
	doc := object.union(observe(reference, pin("unapproved.example/project/app")), {
		"expected": object.union(base.expected, {"private_registry": {"host": null, "region": "eu-west-1"}}),
		"incomplete": ["private registry account is unresolved"],
	})
	results := deny with input as doc
	count(results) == 2
	"private registry account is unresolved [rule: images.coverage]" in results
	some item in results
	contains(item, "unapproved.example")
	endswith(item, "[rule: images.unapproved-registry]")
}

test_exact_and_unexpired_reference_exception if {
	reference := "quay.io.example.invalid/project/app:tag"
	doc := object.union(observe(reference, reference), {"expected": object.union(base.expected, {
		"exceptions": [{"subject": reference, "expires": "2026-05-01"}],
	})})
	results := deny with input as doc
	count(results) == 0
}

test_expired_and_cross_scope_exceptions_do_not_apply if {
	reference := "quay.io.example.invalid/project/app:tag"
	doc := object.union(observe(reference, reference), {"expected": object.union(base.expected, {
		"exceptions": [{"subject": reference, "expires": "2026-04-20"},
			{"subject": "quay.io.example.invalid/*:tag", "expires": "2026-05-01"}],
	})})
	results := deny with input as doc
	count(results) == 2
}

test_missing_container_observation_reports_coverage if {
	doc := object.union(base, {"incomplete": ["running pod platform/worker has no app container observations"]})
	results := deny with input as doc
	results == {"running pod platform/worker has no app container observations [rule: images.coverage]"}
}
