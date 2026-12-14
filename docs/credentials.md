# Credentials

`make test` uses local fixtures. `make sync` reads public FedRAMP data over HTTPS. Live runs need read access to the selected targets.

## GitHub

Create a fine-grained personal access token for the repositories listed in `environments/<env>.yaml`, including the private platform repository and configured register source. Use the organization as the resource owner. Grant read access to Administration for protection rules and bypass actors, Pull requests and Issues for reviews and timelines, Checks and Commit statuses for CI, Contents for branches and comparisons, and Metadata. The collectors also read public Prow configuration. Use a short expiration and keep the token in your shell's secret store or the ignored `.envrc`. Set `GITHUB_TOKEN` for `gh`. Check for a conflicting `GH_TOKEN` if access differs from the token you selected.

Fine-grained tokens expose commit statuses on private repositories. When a required check run cannot be read, the merge policy records incomplete evidence. An unreadable repository produces a target error in `results.json`. The remaining targets still run.

Baseline files use the repository, branch, and directory under `records` in the environment
definition. An empty or omitted branch uses `main`. The reader uses repository metadata, Git
references, file contents and file history. The branch protection and merge checks include the configured source
automatically. The verification CLI prints counts and the source revision.
A local validation checks a proposal's schema and scope before review.
Daily merge review for the register branch reads first-parent history, pull requests, reviewer
permissions, timelines and comments. Branch protection checks the current Classic settings and
rulesets, including bypass actors.

```sh
python -m tool registers validate /path/to/entry-points.yaml
python -m tool registers verify entry-points --env integration
```

### Local register drafts

For development, set `RSC_RECORDS_LOCAL` to a directory of draft scoped register YAML files outside
this repository. Migrated collectors read `<name>.yaml` from that directory and require a valid
scope for the selected environment. Draft exceptions need an explicit `starts` date because there
is no pinned GitHub commit date.

```sh
python -m tool registers validate /path/to/drafts/entry-points.yaml
RSC_RECORDS_LOCAL=/path/to/drafts python -m tool registers verify entry-points --env integration
RSC_RECORDS_LOCAL=/path/to/drafts make run CHECK=aws-public-entry-points
```

The run records `"registers": "local"` in `results.json`. An otherwise passing target that cites a
local draft has incomplete evidence with rule `runner.registers-local`. Local drafts are suitable for development
only. Keep the files out of Git and use pinned GitHub registers for attested results.

## AWS

Run `kinit` before collection. A ticket usually lasts about ten hours. Renew it if the collector reports “Kerberos authentication failed”.

The runner sets up one temporary AWS config for the run. It reads the logical accounts and regions from `environments/<env>.yaml` and resolves account IDs from the sibling `rosa-seaplane-internal/infra/accounts/<snapshot>/terragrunt-accounts.json`. It uses the sibling `rosa-seaplane/scripts/dev/cached_saml_credentials_process.py` through `uv` for the SAML login. Override the checkout with `RSC_SEAPLANE_REPO` or the snapshot file with `RSC_ACCOUNTS_FILE`.

Each AWS target uses its account's `rsc-<account>-ro` profile. In integration, the control-account
SAML jump role assumes the compliance runner, which assumes the target account's read-only role.
Environments without a configured runner SAML role use the target account's admin profile as the
source for the read-only role. The temporary config is removed after the run. Keep exported AWS
mock credentials out of the collection shell.

### Role ownership and log access

Platform Terraform manages the integration roles. Request changes through the platform owners.
The legacy [role definition](../environments/aws-readonly-role.yaml) and `aws-role apply` and
`delete` commands are outside the collection workflow. Applying the legacy definition can
overwrite the managed trust policy.

For Logs Insights, check the exact regional log groups declared in `clusters[].audit-log-group`,
`gateways[].access-log-group` and `trail-log-groups` against the deployed permissions.
The EKS audit review filters the declared groups to audit streams. Confirm account scope, role
provisioning and group access separately before collecting in another environment.

### Security Hub

Use the compliance read-only role to read the Security Hub status, the enabled standards, control
metadata and active findings. The checks require AWS Foundational Security Best Practices v1.0.0
and CIS AWS Foundations Benchmark v1.4.0 to be ready in the assessed regions. The AWS Config
`ListConfigurationRecorders` API shows the service-linked recorder during readiness checks.

Platform owners manage Security Hub, standards and Inspector. Review the configured
`thresholds.vulnerability-days` mapping before using Inspector deadlines for reporting.

## Local trust center

`make push` needs local filesystem access. Set `TRUSTCENTER_DIR` to change the storage directory. Restrict access to its private side. If shared artifacts have a published address, set `TRUSTCENTER_BASE_URI` before running `make sdr` to include links to them.
