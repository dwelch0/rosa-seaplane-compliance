import "time"

check: "running-images"
target: #Name
collected_at: time.Time
images: [...#Image]
excluded_containers: int & >=0
incomplete: [...#Name]
expected: #Expected

#Name: string & !=""
#Image: {
	kind: "app" | "init"
	reference: string
	image: string
	image_id: string
	count: int & >0
	containers: [#Container, ...#Container]
}
#Container: {namespace: #Name, pod: #Name, uid: #Name, name: #Name}
#Expected: {
	registry_hosts: [#Name, ...#Name]
	private_registry: {host: null | #Name, region: #Name}
	exceptions: [...#Exception]
	provenance: {exceptions: #RegisterSource, private_registry: #RegistrySource}
}
#Exception: {
	id: #Name
	subject: #Name
	expires: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}$"
}
#RegisterSource: {local: true, file: #Name} | {repository: #Name, path: #Name, branch: #Name, revision: #Name, blob: #Name}
#RegistrySource: {
	parameter: "resolved" | "unavailable" | "invalid"
	deployment_file: "resolved" | "unused" | "unavailable" | "invalid" | "not-configured"
	file_sha256: null | (string & =~"^[0-9a-f]{64}$")
}
