import timestamp "time"

check:        "api-audit-trail"
target:       #Text
collected_at: timestamp.Time
covers_date:  string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
gateway: {records: #Count, forwarded: #Count, gateway_only: #Count, unclassified: #Count}
application: {records: #Count, unclassified: #Count, complete: bool, start: timestamp.Time, end: timestamp.Time}
requests: {[#RequestID]: #Pair}
incomplete: [...#Text]
expected: {
	correlation_seconds: int & >=1 & <=3600
	labels: {cluster_name: #Text, namespace: #Text, container: #Text}
}
#RequestID: string & =~"^[A-Za-z0-9_+=/-]{1,128}$"
#Count:     int & >=0
#Text:      string & !=""
#Pair: {
	gateway: [#Attempt, ...#Attempt]
	application: [...#Completion]
}
#Attempt: {
	time:   timestamp.Time
	method: #Text
	caller: #Text
}
#Completion: {
	#Attempt
	operation:     string
	resource:      string
	authorization: "allow" | "deny" | "error" | "unknown"
	status:        0 | (int & >=100 & <=599)
}
