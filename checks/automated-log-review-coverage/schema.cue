import "time"

check:        "automated-log-review-coverage"
target:       #Text
collected_at: time.Time
regions: [#Region, ...#Region]
topics: [...#Topic]
expected: {
	finding_sources: [#Source, ...#Source]
	finding_min_severity: "low" | "medium" | "high" | "critical"
	insufficient_data_hours: int & >0
}

#Text:   string & !=""
#Source: "guardduty" | "security-hub"
#Region: {
	region: #Text
	routes: [...#Route]
	other_rules: int & >=0
	alarms: [...#Alarm]
}
#Route: {
	name:    #Text
	enabled: bool
	matched_sources: [...#Source]
	filtered_sources: [...#Source]
	targets: [...#Text]
}
#Alarm: {
	name:        #Text
	enabled:     bool
	state:       "ok" | "alarm" | "insufficient-data"
	state_since: time.Time
	alarm_actions: [...#Text]
}
#Topic: {
	arn:       #Text
	total:     int & >=0
	confirmed: int & >=0 & <=total
}
