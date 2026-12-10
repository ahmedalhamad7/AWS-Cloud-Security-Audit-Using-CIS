# AWS Cloud Security Auditor

A read-only, Python-based AWS cloud security posture assessment tool. It inventories configuration through Boto3 and evaluates 33 checks across ten service areas. Results include evidence, severity, control mapping and remediation guidance, with local HTML, JSON and CSV output.

## Scope and CIS alignment

- 23 directly mapped configuration checks and 6 partial checks referencing selected CIS AWS Foundations Benchmark **v5.0.0** requirements.
- 4 supplementary security checks, deliberately excluded from the CIS-mapped score.
- The AWS Security Hub CSPM documentation publishes the v5.0.0 mapping. CIS v7.1.0 is newer (November 2026), and this project does not claim v7.1.0 compliance.
- This is a portfolio assessment implementation, not a CIS-certified product or exhaustive compliance assessment. Direct mappings are not a guarantee of full equivalence to official audit procedures. See [coverage and limitations](docs/CONTROL_COVERAGE.md) and the [CSV mapping](docs/control-matrix.csv).

## Architecture

```mermaid
flowchart TD
    A[CLI and AWS credential chain] --> B[STS account verification]
    B --> C[Selected regions and global services]
    C --> D[Read-only Boto3 queries and pagination]
    D --> E[Control registry and assessment engine]
    E --> F[Evidence and status classification]
    F --> G[HTML / JSON / CSV]
```

| Service | Coverage examples |
|---|---|
| IAM | Root access keys, root MFA, console MFA, password policy, active key age, unused keys, directly attached policies, certificates, Access Analyzer |
| S3 | Bucket/account public-access blocks, public policy/ACL indicators, MFA delete |
| EC2/EBS | IPv4/IPv6 remote administration rules, default security groups, IMDSv2, EBS encryption defaults and existing volumes |
| VPC | Flow logs and public administrative NACL rules |
| CloudTrail | Active multi-region trail, management events, KMS encryption, log integrity, destination bucket access logging |
| AWS Config | Recorder activity, broad recording scope, service-linked role |
| RDS | Public accessibility, storage encryption, automatic minor upgrades |
| EFS | File system encryption |
| KMS | Eligible customer key rotation |
| Security Hub | Hub accessibility/enablement indicator |

## Quick start (no AWS access required)

Python 3.11+ is required. In PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
aws-audit --list-controls
aws-audit --demo --output reports/demo
python -m pytest -q
```

On Linux/macOS use `source .venv/bin/activate` to activate the environment. The demo makes no AWS requests and deliberately produces all five statuses, including ERROR; exit code 2 is expected. Open `reports/demo/assessment.html` locally. A pre-generated [synthetic report](examples/demo-report/assessment.html) is included. The demo shows the reporting format, not test results or real AWS findings.

## Audit an authorized AWS account

Use an authorized dedicated read-only role, preferably through AWS IAM Identity Center/SSO or temporary role credentials. The example policy in `iam/audit-policy.json` enumerates the actions used by the tool; a separate administrator must provision the role and trust relationship. `Resource: "*"` is used for list and cross-resource discovery, so review resource scoping, permissions boundaries and organizational restrictions before granting access. Never store credentials in the repository. No policy is installed automatically.

```powershell
# For an already configured SSO profile (AWS CLI v2):
aws sso login --profile security-audit
aws sts get-caller-identity --profile security-audit

# Replace the account ID with the intended account.
aws-audit --profile security-audit --expected-account 123456789012 --regions eu-west-1 eu-central-1 --output reports/audit-01

# Discover all enabled regions in the authenticated account.
aws-audit --profile security-audit --expected-account 123456789012 --all-regions

# Run selected controls and fail CI on high/critical findings.
aws-audit --profile security-audit --regions eu-west-1 --controls IAM.5 EC2.7 EC2.53 EBS.ENCRYPT --fail-on HIGH
```

The tool uses the normal Boto3 credential provider chain (profiles, SSO, assumed roles, environment or instance/task credentials). It never prompts for passwords or writes AWS credentials. If no region is specified, the session region or `eu-west-1` is used. IAM and S3 checks run once; regional checks run in every selected region. S3 bucket operations use the SDK's regional redirect handling. CloudTrail home-region checks require selecting those regions. The tool is intended for a single authenticated commercial AWS account at a time; multi-account federation/Organizations aggregation and non-commercial partitions have not been tested. A profile can point to an assumed role. Use `--expected-account` as a safety guard.

## Understanding results

| Status | Meaning |
|---|---|
| PASS | The implemented observation meets the selected check. |
| FAIL | A tested configuration condition violates the check; partial and supplementary failures require contextual review. |
| ERROR | Access denied, API failure, incomplete response or similar; result cannot be relied upon. |
| MANUAL | Additional review is required; partial positive observations are never labeled PASS. |
| NOT_APPLICABLE | No matching resources, or a resource is outside the implemented condition. |

The report's percentage is a descriptive pass rate across determinate **directly mapped resource observations**, not a CIS compliance score. It is not a control-level or account-wide score. Resource counts, repeated regional checks, missing permissions and non-assessed controls affect interpretation. Review ERROR and MANUAL findings and the scope notes before drawing conclusions. The assessment is point-in-time; concurrent resource changes and eventual consistency may affect it.

| Exit code | Meaning |
|---|---|
| 0 | Run completed, no configured failure threshold triggered; manual findings may remain. |
| 1 | At least one FAIL at/above `--fail-on` threshold. |
| 2 | At least one assessment ERROR (takes precedence over 1). |
| 3 | Audit could not start or write reports (e.g., unexpected account). |

## Reports and data handling

Each run creates `assessment.html`, `assessment.json` and `assessment.csv`. Existing report files are not overwritten. HTML values are escaped, and CSV cells with formula-like prefixes are neutralized. Local reports contain account IDs, resource identifiers and security configuration findings. They are sensitive even without credentials. The `reports/` directory is ignored by Git; do not commit real reports elsewhere. Restrict local access and use encrypted storage where appropriate. Files are set to owner read/write on POSIX systems; Windows access control depends on the local filesystem ACLs. The sample reports contain only fictional data. No reports are transmitted or uploaded by the tool.

## Implementation and testing

- Registry-driven checks: adding a control means registering metadata and an independent evaluator.
- Paginated inventory, cached successful inventories within a regional scan, standard SDK retries and timeouts.
- AWS API errors are separated from findings; individual resource errors are handled where feasible.
- No resource creation, update, deletion, remediation, access key generation or secret retrieval.
- 50 automated tests passed locally: pure logic, mocked services, Botocore Stubber, pagination, error handling, report escaping and account guard.
- GitHub Actions runs tests and builds a synthetic report on Python 3.11/3.12 without AWS credentials.
- Live AWS checks, actual IAM permissions and remote CI have not been verified. Validate against a disposable authorized AWS account before operational use.

## Layout

```text
src/aws_auditor/     CLI, registry, checks and report generation
 tests/              Offline unit/API-stub tests
 iam/                Example read-only audit policy
 docs/               Coverage mapping and explicit gaps
 examples/           Synthetic sample reports
 .github/workflows/  Offline CI workflow
```

## References

- [AWS Security Hub CSPM — CIS Foundations Benchmark version mapping](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html)
- [AWS Security Hub CSPM — control reference](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-controls-reference.html)
- [CIS Amazon Web Services Benchmarks](https://www.cisecurity.org/benchmark/amazon-web-services)
- [CIS November 2026 benchmark update](https://www.cisecurity.org/insights/blog/cis-benchmarks-november-2026-update)
- [Boto3 documentation](https://boto3.amazonaws.com/v1/documentation/api/latest/index.html)
