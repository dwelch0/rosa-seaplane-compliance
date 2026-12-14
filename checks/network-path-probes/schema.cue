import "time"

check:        "network-path-probes"
target:       #Text
collected_at: time.Time
covers_date:  string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
paths: [...#Observation]
unmatched_series: [...#Text]
expected: {paths: [...#Path], max_gap_seconds: int & >0}

#Text: string & !=""
#Path: {
	path:               #Text
	source_namespace:   #Text
	expected:           "allow" | "deny"
	destination_sha256: string & =~"^[a-f0-9]{64}$"
	if expected == "deny" {control_path: #Text}
}
#Observation: {
	path:                       #Text
	samples:                    int & >=0
	successes:                  int & >=0 & <=samples
	max_gap_seconds:            number & >=0
	failures_with_live_peer:    int & >=0 & <=(samples - successes)
	failures_with_live_control: int & >=0 & <=(samples - successes)
}
