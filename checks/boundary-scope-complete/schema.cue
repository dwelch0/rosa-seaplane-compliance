import "time"

check:        "boundary-scope-complete"
target:       #Name
collected_at: time.Time

opted_in_regions: [...#Name]
regions: [#Region, ...#Region]
accounts: [...#Name]
expected: #Expected

#Name: string & !=""
#Region: {
	name: #Name
	clusters: [...#Name]
	pipelines: [...#Name]
}
#Placement: {
	name: #Name
	region: #Name
}
#Expected: {
	regions: [#Name, ...#Name]
	clusters: [...#Placement]
	pipelines: [...#Placement]
	accounts: [...#Name]
}
