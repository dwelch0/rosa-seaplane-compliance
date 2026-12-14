import "time"

check: "api-gateway-access-logs"
target: string & !=""
collected_at: time.Time
covers_date: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
gateways: [#Gateway]
incomplete: [...string & !=""]

#Gateway: {
	name: string & !=""
	region: string & !=""
	stage: string & !=""
	destination: string
	fields: [...#Field]
	variables: [...string & !=""]
	expected: {
		destination: string
		group: string & !=""
		authentication: "aws-iam" | "none"
	}
	intervals: [...#Interval]
}

#Field: "request_id" | "caller" | "method" | "resource" | "status" |
	"request_time" | "source_ip" | "integration_status" | "integration_latency"

#Interval: {
	index: int & >=0 & <288
	records: #Count
	forwarded: #Count & <=records
	missing_caller: #Count & <=forwarded
	forbidden: #Count & <=records
	throttled: #Count & <=records
	server_errors: #Count & <=records
}

#Count: int & >=0
