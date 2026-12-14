import "time"

check: "aws-security-group-egress"
target: #Name
collected_at: time.Time
regions: [#Region, ...#Region]
incomplete: [...#Name]
expected: {exceptions: [...#Exception], provenance: #Provenance}

#Name: string & !=""
#Region: {region: #Name, security_groups: [...#Group]}
#Group: {id: #Name, name: #Name, vpc: #Name, default: bool, egress: [...#Rule]}
#Rule: {
	protocol: #Name
	from_port: null | (int & >=-1 & <=65535)
	to_port: null | (int & >=-1 & <=65535)
	cidrs: [...#Name]
	prefix_lists: [...#Name]
	referenced_groups: [...#Name]
}
#Exception: {
	id: #Name
	region: null | #Name
	subject: #Name
	expires: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
}
#Provenance: {local: true, file: #Name} | {repository: #Name, path: #Name, branch: #Name, revision: #Name, blob: #Name}
