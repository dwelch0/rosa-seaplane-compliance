package checks.data_store_retention

import rego.v1

applies if input.check == "data-store-retention"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])
subject(region, store) := sprintf("%s %s/%s", [region, store.kind, store.store])

matches(entry, region, store) if {
	entry.region in {null, region}
	entry.kind == store.kind
	entry.store == store.store
}

objectives(region, store) := {entry | some entry in input.expected.objectives; matches(entry, region, store)}
approved(region, store) := {entry | some entry in objectives(region, store); entry.status == "approved"}

age_minutes(store) := age if {
	store.latest_recoverable_at != null
	age := (time.parse_rfc3339_ns(input.collected_at) - time.parse_rfc3339_ns(store.latest_recoverable_at)) / time.parse_duration_ns("1m")
	age >= 0
}

shortfalls(store, objective) := union({
	{"the recovery mechanism is disabled" | store.mode == "disabled"},
	{reason |
		store.mode == "enabled"
		some days in store.retention_days
		days < objective.min_retention_days
		reason := sprintf("retention of %v days is below the %d-day minimum", [days, objective.min_retention_days])
	},
	{reason |
		store.mode == "enabled"
		age_minutes(store) > objective.rpo_minutes
		reason := sprintf("latest recoverable point %s exceeds the %d-minute RPO", [store.latest_recoverable_at, objective.rpo_minutes])
	},
})

has_retention(store) if {
	store.unknown_retention_count == 0
	count(store.retention_days) + store.no_expiry_count > 0
}

gaps(store) := union({
	{"recovery mechanism status" | store.mode == "unknown"},
	{"retention timing" | store.mode == "enabled"; not has_retention(store)},
	{"recoverable point freshness" | store.mode == "enabled"; not age_minutes(store)},
})

deny contains msg if {
	applies
	some region in input.regions
	some store in region.stores
	count(objectives(region.region, store)) == 0
	msg := with_rule("retention.unlisted-store", sprintf("%s has no recorded recovery objective", [subject(region.region, store)]))
}

deny contains msg if {
	applies
	some region in input.regions
	some store in region.stores
	entries := approved(region.region, store)
	count(entries) == 1
	some objective in entries
	some reason in shortfalls(store, objective)
	msg := with_rule("retention.below-objective", sprintf("%s: %s", [subject(region.region, store), reason]))
}

missing_facts(store, entries) := sort(gaps(store)) if count(entries) == 1
else := ["one unambiguous approved recovery objective"]

deny contains msg if {
	applies
	some region in input.regions
	some store in region.stores
	count(objectives(region.region, store)) > 0
	missing := missing_facts(store, approved(region.region, store))
	count(missing) > 0
	msg := with_rule("retention.incomplete", sprintf("%s lacks %s", [subject(region.region, store), concat(", ", missing)]))
}

deny contains msg if {
	applies
	some entry in input.expected.objectives
	entry.status == "approved"
	count([store | some region in input.regions; some store in region.stores; matches(entry, region.region, store)]) == 0
	msg := with_rule("retention.incomplete", sprintf("approved objective %s has no matching live inventory", [entry.id]))
}
