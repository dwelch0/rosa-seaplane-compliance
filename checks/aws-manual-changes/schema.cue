import clock "time"

check:        "aws-manual-changes"
target:       #Text
collected_at: clock.Time
covers_date:  string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
scans: [#Scan, ...#Scan]
expected: #Expected
incomplete: [...#Text]

#Text:        string & !=""
#Region:      string & =~"^[a-z]{2}(-[a-z]+)+-[0-9]+$"
#EventSource: string & =~"^[a-z0-9.-]+$"
#EventName:   string & =~"^[A-Za-z][A-Za-z0-9]*$"

#Scan: {
	region:   #Region
	source:   "trail-logs" | "event-history"
	excluded: int & >=0
	changes: [...#Change]
}
#Change: {
	actor:        #Text
	event_source: #EventSource
	event_name:   #EventName
	count:        int & >0
	first:        clock.Time
	last:         clock.Time
}
#Expected: {
	automation: [...#Approval]
	provenance: #Provenance
}
#Approval: {
	id:               #Text
	actor:            string & =~"^(iam:(role|user)/[A-Za-z0-9+=,.@_-]+|aws-service:[a-z0-9.-]+)$"
	region:           null | #Region
	status:           "proposed" | "approved"
	class:            "automation" | "deployment" | "service" | "operator-tool"
	source_reference: string & =~"^https://[^\\s]+$"
	allowed_sensitive_events: [...(string & =~"^[a-z0-9.-]+:[A-Za-z][A-Za-z0-9]*$")]
}
#Provenance: {local: true, file: #Text} | {
	repository: #Text
	path:       #Text
	branch:     #Text
	revision:   #Text
	blob:       #Text
}
