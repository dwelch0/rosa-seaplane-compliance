import "time"

check:        "data-store-retention"
target:       #Text
collected_at: time.Time
regions: [#Region, ...#Region]
buckets_outside_regions: int & >=0
expected: {objectives: [...#Objective], provenance: #Provenance}

#Text: string & !=""
#Kind: "dynamodb" | "rds" | "s3" | "aws-backup"
#Region: {
	region: #Text
	stores: [...#Store]
	cluster_members: int & >=0
	backup_vaults:   int & >=0
}
#Store: {
	kind:  #Kind
	store: #Text
	mode:  "enabled" | "disabled" | "unknown"
	retention_days: [...(number & >=0)]
	earliest_recoverable_at: null | time.Time
	latest_recoverable_at:   null | time.Time
	unknown_retention_count: int & >=0
	no_expiry_count:         int & >=0
	source_states: {[#Text]: int & >0}
}
#Objective: {
	id:                 #Text
	region:             null | #Text
	kind:               #Kind
	store:              #Text
	status:             "proposed" | "approved"
	rpo_minutes:        int & >=0
	min_retention_days: int & >0
	source_reference:   string & =~"^https://[^\\s]+$"
}
#Provenance: {local: true, file: #Text} | {repository: #Text, path: #Text, branch: #Text, revision: #Text, blob: #Text}
