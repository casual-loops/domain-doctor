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

## Production Operational Health

The November 28, 2026 production review confirmed zero failed systemd units, no system journal errors in the final one-hour window, and no Caddy warnings or higher in the reviewed 24-hour window. The v1.3.3 container was healthy and the reviewed application log sample contained only HTTP 200 responses. Historical PAM errors did not recur during the final observation window.

This establishes a point-in-time operational health baseline rather than continuous error-free operation. Formal production logging and retention standards remain deferred to [#31](https://github.com/casual-loops/domain-doctor/issues/31). Keep sensitive logs and operational configuration details private.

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

### November 2026 maintenance disposition

The published v1.3.3 image was scanned on November 28, 2026. The maintenance record reports no critical findings and no high-severity Debian findings with an available fix. Remaining unfixed upstream package findings are not treated as remediated or categorically inapplicable. They remain subject to scheduled scanning, applicability review, and remediation when fixes become available. The hardened runtime reduces exposure but does not establish immunity from package vulnerabilities.

The setuptools finding is handled separately through the conditional exception above. The exception is limited to the specific CVE, Python package type, severity, and installed version, and is permitted only after the image passes the absence checks. It expires after February 28, 2027. The complete scan report remains available as a workflow artifact when the workflow runs.

Review the exception and upstream findings monthly and reassess sooner when fixes or relevant advisories become available. The security workflow configuration has been reviewed against this policy. Successful execution of the new workflow is a required CI validation step before merging the preventive maintenance branch; consult the associated pull request for execution results.

Detailed applicability assessments, operational risk decisions, and sensitive infrastructure information must be maintained privately.

## Backup and Recovery

Before infrastructure changes, preserve relevant production configuration, restrict backup access, and verify archive integrity. Retain the currently deployed versioned container image and at least one previously validated release as a rollback candidate. Application source and versioned releases are maintained in the repository and container registry.

During the November 2026 maintenance cycle, local configuration backup creation, permissions, and archive integrity were recorded as validated. The operator also confirmed that the current and previous application release images remain locally available. Image availability establishes a rollback option, not proof of successful restoration. A full recovery exercise was not performed as part of this review.

Local backups and retained images do not provide independent disaster recovery from loss of the hosting environment. Further backup automation and recovery validation are tracked in [#32](https://github.com/casual-loops/domain-doctor/issues/32), and image retention improvements are tracked in [#33](https://github.com/casual-loops/domain-doctor/issues/33). Keep backup contents, storage locations, and detailed recovery arrangements private.

## Documentation and Deployment Baseline

The [README](../README.md) describes development and application capabilities. The [Production Deployment Guide](PRODUCTION.md) defines the separate versioned production runtime and validation procedure. The repository development Compose settings (including log rotation) must not be assumed to represent the live production configuration. Changes to the Dockerfile and CI on the preventive maintenance branch apply to subsequent builds and do not retroactively modify the published v1.3.3 image.

The current release and loopback-only port binding were confirmed from the production container inventory. On November 28, 2026, the operator verified all documented runtime controls on the active v1.3.3 container: unprivileged `app` user, read-only root filesystem, all Linux capabilities dropped, no new privileges, `unless-stopped` restart policy, init enabled, and the bounded `/tmp` mount with `rw,noexec,nosuid,nodev,size=64m`. The documented production runtime baseline matches the supplied inspection results. Retain only sanitized validation results in the public repository.

## November 2026 Preventive Maintenance Summary

The November 28, 2026 maintenance cycle established a validated production baseline on v1.3.3. Host and infrastructure maintenance, application deployment, dependency and container security assessment, regression testing (75 tests passed), external availability and notification validation, production log review, local recovery baseline review, and runtime documentation reconciliation are recorded in [#27](https://github.com/casual-loops/domain-doctor/issues/27).

Remaining risks and limitations include unpatched upstream package findings, the conditional setuptools scanner exception, and the absence of a validated independent disaster recovery capability. The exception has a defined review deadline and upstream findings remain subject to scheduled review. A full recovery exercise was not performed. The previous release image is a rollback candidate, not a tested restore or a current security baseline.

Operational improvements are tracked separately in issues [#31](https://github.com/casual-loops/domain-doctor/issues/31) through [#37](https://github.com/casual-loops/domain-doctor/issues/37). A further application release is not planned solely for these documentation and preventive maintenance changes; build and workflow changes will apply to subsequent builds. Successful CI validation and maintainer review are required before merging the branch and closing the maintenance issue.

## Dependency Management

Dependabot monitors Python dependencies, Docker base images, and GitHub Actions dependencies.

Dependency updates require review and successful CI validation before merging.

Production and development dependency lock files must remain consistent. Python dependency installations must retain package hash verification.

## Security Reports

GitHub Actions generates container vulnerability reports and a CycloneDX software bill of materials.

Security reports are retained as workflow artifacts for 30 days. Findings requiring action should be tracked through the appropriate maintenance or security issue.
