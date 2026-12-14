# One-time setup

Run these commands from the repository root.

Install Python, Go, `gh`, `jq`, the AWS CLI and `uv`. Add Go's binary directory to your path.

```sh
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
go install github.com/open-policy-agent/conftest@v0.71.1
go install cuelang.org/go/cmd/cue@v0.17.1
make test
```

For live collection, keep sibling checkouts at `../rosa-seaplane` and `../rosa-seaplane-internal`. Set a read-only `GITHUB_TOKEN` and obtain a Kerberos ticket with `kinit`. See [credentials](docs/credentials.md).

For `workload-manifest-policy`, put Helm on the path. The collector renders the declared vendored charts with `helm template`. Dependency inventory uses Conftest's HCL parser for Terraform provider declarations.
