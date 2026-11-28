# Domain Doctor Maintenance

## Purpose

Establish a consistent preventive maintenance process to preserve the security, reliability, supportability, and operational health of Domain Doctor.

## Maintenance Schedule

| Activity | Frequency |
|---|---|
| Dependabot update review | Weekly |
| Python dependency vulnerability scanning | Weekly and on repository changes |
| Container vulnerability scanning | Weekly and on repository changes |
| GitHub security alert review | Weekly |
| Production operating system updates | Monthly |
| Infrastructure service updates | Monthly |
| Backup and recovery review | Monthly |
| Container image retention review | Monthly |
| Vulnerability exception review | Monthly |
| Comprehensive maintenance assessment | Quarterly |

Critical security advisories should be assessed outside the scheduled maintenance cycle when necessary.

## External Availability Monitoring

External production application availability is monitored from outside the production hosting environment using agentless Checkmk HTTPS checks. A logical application host represents the service independently of the underlying infrastructure.

The monitoring configuration includes two distinct service checks:

- **Website Availability:** Verifies that the public HTTPS website responds as expected.
- **Application Health:** Verifies that the application health endpoint responds as expected.

Application availability is evaluated at the service level rather than inferred from the logical host state. These checks complement, rather than replace, infrastructure monitoring.

### Implementation Validation

Recorded November 28, 2026:

- [x] Logical application host created.
- [x] Website Availability check reports OK.
- [x] Application Health check reports OK.
- [x] External HTTPS monitoring operational.
- [x] No additional production agent or firewall configuration required.
- [x] Effective contact-group assignment and notification rule matching validated.
- [x] Problem notification delivery validated for both services.
- [x] Recovery notification delivery validated for both services.

The monitoring checks and notification delivery are operational. On November 28, 2026, the operator confirmed successful notification testing for Website Availability and Application Health, including problem and recovery delivery. Monitoring and notification acceptance are complete. Repeat notification validation when routing or delivery settings change.

Review service state, effective notification routing, and any outstanding monitoring exceptions during preventive maintenance. Configuration standards and repeatable onboarding procedures are maintained in the [homelab infrastructure repository](https://github.com/casual-loops/homelab-infrastructure). Live monitoring destinations, credentials, and sensitive topology must remain outside public documentation.

## Vulnerability Management

Vulnerability findings must be assessed based on severity, remediation availability, component applicability, runtime exposure, and existing security controls.

### Enforcement Policy

- Critical vulnerabilities block security validation.
- High-severity container vulnerabilities with available fixes block security validation.
- Unpatched upstream vulnerabilities remain visible and subject to periodic review.
- Python dependency audit findings block security validation.
- Scanner execution failures block security validation.
- Exceptions must be narrowly scoped, justified, and time limited.

### Scanner Exceptions

#### CVE-2025-47273

- **Component:** setuptools 70.3.0
- **Classification:** Conditional scanner false positive
- **Identified:** November 28, 2026
- **Review deadline:** February 28, 2027
- **Rationale:** Trivy may identify setuptools through pip's embedded software inventory even though the affected setuptools implementation is absent from the container.
- **Verification:** The security workflow checks for the absence of the installed setuptools module and affected package_index.py implementation before applying the exception.
- **Scope:** Only the specific high-severity Python package finding is excluded from blocking enforcement. The original vulnerability report is retained.

References:

- https://github.com/aquasecurity/trivy/discussions/11031
- https://github.com/pypa/pip/issues/14031
- https://github.com/advisories/GHSA-5rjg-fvgr-3xxf

### Upstream Vulnerabilities

Remaining Debian package vulnerabilities without available remediation must be monitored through scheduled security scans and reviewed when package updates become available.

Detailed applicability assessments, operational risk decisions, and sensitive infrastructure information must be maintained privately.

## Dependency Management

Dependabot monitors Python dependencies, Docker base images, and GitHub Actions dependencies.

Dependency updates require review and successful CI validation before merging.

Production and development dependency lock files must remain consistent. Python dependency installations must retain package hash verification.

## Security Reports

GitHub Actions generates container vulnerability reports and a CycloneDX software bill of materials.

Security reports are retained as workflow artifacts for 30 days. Findings requiring action should be tracked through the appropriate maintenance or security issue.
