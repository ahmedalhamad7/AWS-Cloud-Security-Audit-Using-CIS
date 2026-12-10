# Control coverage

Baseline: selected CIS AWS Foundations Benchmark v5.0.0 requirements, mapped using [AWS Security Hub CSPM's version comparison](https://docs.aws.amazon.com/securityhub/latest/userguide/cis-aws-foundations-benchmark.html). Descriptions are original summaries, not verbatim benchmark content. Severity is assigned by this project, not an official CIS rating.

**Mapped** means a directly mapped configuration check, not independently certified equivalence to every CIS audit step. **Partial** means an intentionally incomplete implementation; a satisfactory observed condition is reported as MANUAL rather than PASS. **Supplementary** has no CIS v5 requirement assigned.

| Check | CIS v5 | Scope | Coverage | Description |
|---|---|---|---|---|
| IAM.4 | 1.3 | global | mapped | Root access keys absent |
| IAM.9 | 1.4 | global | mapped | Root MFA |
| IAM.15 | 1.7 | global | mapped | Password length at least 14 |
| IAM.16 | 1.8 | global | mapped | Password reuse prevention |
| IAM.5 | 1.9 | global | mapped | Console IAM users require MFA |
| IAM.3 | 1.13 | global | mapped | Active access key age |
| IAM.2 | 1.14 | global | mapped | No policies directly attached to IAM users |
| IAM.28 | 1.19 | regional | mapped | External access analyzer enabled |
| S3.1 | 2.1.4 | global | partial | Bucket public-access blocks |
| S3.PUBLIC | — | global | supplementary | Public bucket policy or ACL indicators |
| S3.20 | 2.1.2 | global | mapped | Bucket MFA delete |
| S3.ACCOUNT | — | global | supplementary | Account public access block |
| EC2.53 | 5.3 | regional | partial | Public IPv4 SSH/RDP exposure |
| EC2.54 | 5.4 | regional | partial | Public IPv6 SSH/RDP exposure |
| EC2.2 | 5.5 | regional | mapped | Default security groups empty |
| EC2.7 | 5.1.1 | regional | mapped | EBS default encryption |
| EBS.ENCRYPT | — | regional | supplementary | Existing EBS volumes encrypted |
| EC2.8 | 5.7 | regional | mapped | IMDSv2 required |
| EC2.6 | 3.7 | regional | mapped | VPC reject flow logging |
| EFS.8 | 2.3.1 | regional | mapped | EFS data encryption |
| RDS.2 | 2.2.3 | regional | mapped | RDS public access disabled |
| RDS.3 | 2.2.1 | regional | mapped | RDS storage encryption |
| RDS.13 | 2.2.2 | regional | mapped | RDS automatic minor upgrades |
| KMS.4 | 3.6 | regional | mapped | Eligible customer KMS key rotation |
| CloudTrail.1 | 3.1 | regional | mapped | Active multi-region management event trail |
| CloudTrail.2 | 3.5 | regional | mapped | CloudTrail KMS encryption |
| CloudTrail.4 | 3.2 | regional | mapped | CloudTrail log integrity validation |
| CloudTrail.7 | 3.4 | regional | mapped | CloudTrail bucket access logging |
| Config.1 | 3.3 | regional | partial | AWS Config recording active |
| SecurityHub.ENABLED | — | regional | supplementary | Security Hub enabled |
| EC2.21 | 5.2 | regional | partial | Network ACL public IPv4 administration rules |
| IAM.26 | 1.18 | global | mapped | IAM server certificate expiration |
| IAM.22 | 1.11 | global | partial | Unused active IAM access keys |

## Known gaps

This is not an exhaustive benchmark implementation. In particular, root hardware MFA, security contacts, alternate contacts, IAM support roles, CloudShell policy attachments, full credential inactivity (passwords), S3 TLS-only policy evaluation, S3 object-level audit coverage, RDS Multi-AZ, CloudWatch metric filters and notification verification, organization-wide controls, and any other CIS requirements not listed remain outside the implemented scope. No unimplemented requirement is presumed compliant.

For partial checks, review the finding evidence: bucket-level public access flags do not determine effective public access; SSH/RDP checks do not encompass all administrative ports or alternative network paths; NACL checks do not calculate ordered reachability; Config requires additional recording-scope checks; stale access key checks exclude password use.

Special cases: root credential removal requires verification if MFA is not reported; delegated organization Access Analyzer coverage may not be visible; advanced CloudTrail event selectors are manual; organization-owned trails/buckets may need access from their owner account; trail log validation/encryption checks are performed only in each selected home region. KMS rotation applies to eligible keys; replicas require checking the primary. VPC flow logs do not evaluate Security Lake delivery. The S3 policy/ACL check reports configuration indicators, not proven reachability; access points, object ACLs and cross-account access are not enumerated.

The [CIS AWS benchmark page](https://www.cisecurity.org/benchmark/amazon-web-services) lists newer versions. Version 7.1.0 was announced in November 2026; this project is pinned to the AWS-published v5.0.0 mapping and has not been validated against v7.1.0.
