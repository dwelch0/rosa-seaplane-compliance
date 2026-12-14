import "time"

check: "secret-rotation-records"
target: #Text
collected_at: time.Time
regions: [#Text, ...#Text]
secrets: [...#Secret]
replicas_skipped: int & >=0
expected: {records: [...#Record], provenance: #Provenance}

#Text: string & !=""
#Secret: {
	region: #Text
	name: #Text
	rotation_enabled: bool
	current_version_id: #Text | null
	current_version_created_at: time.Time | null
}
#Record: {
	id: #Text
	name: #Text
	region: #Text | null
	{method: "aws-schedule"} | {
		method: "external"
		rotated_at: time.Time
		next_due: time.Time
		version_id: #Text
		reference: #Text
	} | {method: "exception"}
}
#Provenance: {local: true, file: #Text} | {
	repository: #Text
	path: #Text
	branch: #Text
	revision: #Text
	blob: #Text
}
