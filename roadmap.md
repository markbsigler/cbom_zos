# cbom-zos roadmap: EU Cyber Resilience Act documentation

**Assessment: 22 December 2026 | Repository revision: `09fea77` | Audience: maintainers and product compliance leads**

**Recommendation:** Keep `cbom-zos` focused on finding and documenting cryptographic use in z/OS applications. Add a release evidence package that connects those findings to the software actually shipped, the manufacturer's risk decisions and the tests that support them. Start with release identity, scan coverage and a product software bill of materials (SBOM), not more detection rules.

The subject is the **product being scanned**, not the scanner. A team should be able to select a released version, explain what was examined, trace a security claim to evidence and identify what is missing. A scan cannot determine legal applicability, perform the manufacturer's conformity assessment or certify compliance.

## What the project can substantiate today

The nine scanners cover source, embedded subsystem statements and configuration. [The orchestrator](packages/cbom-core/src/cbom_core/orchestrator.py) records scan counts, errors and unresolved sites. [The CycloneDX builder](packages/cbom-core/src/cbom_core/cbom_builder.py) links cryptographic assets to source occurrences and optionally to program or configuration units. These are useful inputs to design reviews and tests, particularly for data confidentiality. [Static parsing](docs/parsing-strategy.md) does not establish which modules shipped or which settings are active in production.

I reproduced the validated [PAYROLL-ZOS 2.4.0 CBOM](samples/outputs/cbom.json) from the sample and compared the reports:

| Observation | What it means for a reviewer |
| --- | --- |
| 12 files, 64 findings, 57 distinct cryptographic assets, 14 units labelled `library` | Findings, deduplicated assets and program units are different counts. None counts all shipped software dependencies. |
| Zero scan or parse errors, but 3 unresolved sites | Successful processing does not establish complete coverage. There is no reconciliation against an expected release inventory. |
| [Markdown](samples/outputs/cbom-report.md) records 19 critical findings and 1 suppression; [SARIF](samples/outputs/cbom.sarif.json) contains 23 results | The default SARIF view omits 41 low-risk findings. Retain the inventory and explain report filters. |
| [Sample JUnit](samples/outputs/cbom-junit.xml) has zero failures; rerunning with `--fail-on critical` produced 19 failures and exit 1 | The [sample target](Makefile) deliberately sets `--fail-on none`. JUnit reports enabled gates, not product conformity. |

Two limits matter most. The [release workflow](.github/workflows/release.yml) produces an SBOM for the **scanner image**, not the application. The [CBOM merge routine](packages/cbom-core/src/cbom_core/reporters.py) retains cryptographic assets and rebuilds a flat graph. It cannot substitute for a product SBOM or preserve the full provenance of multiple subsystem scans.

## CRA documentation gap map

The reference is [Regulation (EU) 2024/2847, official text](https://eur-lex.europa.eu/eli/reg/2024/2847/oj/eng). Under Article 31, prepare technical documentation **before placing the product on the market** and keep it updated as appropriate at least throughout support. Annex VII lists the minimum contents, as applicable. The implementation choices and acceptance checks below are recommendations, not prescribed file formats or legal tests.

| Annex VII item | Evidence available now | What the manufacturer needs to add or link |
| --- | --- | --- |
| 1. Product description; Annex II | Application name and version | Intended purpose, relevant software versions, product identifier, applicable hardware illustrations and the user instructions supplied with that release. |
| 2(a), 2(c). Design, development, production and monitoring | Unit-to-asset relationships, source locations and CI reports | Architecture and data flows, component integration, build and deployment records, monitoring procedures and evidence that production and monitoring processes were validated. |
| 2(b), 8. Vulnerability handling and SBOM; Annex I Part II | Cryptographic inventory, policy decisions and baseline differences | Product SBOM, handling procedures, coordinated disclosure policy, evidence of a working reporting address and secure update distribution. Support provision of the SBOM when necessary under a reasoned market surveillance request. |
| 3. Risk assessment; Article 13(2)-(4) | Rule severity and source evidence, especially for Annex I Part I 2(e) | Assess intended and foreseeable use, environment, protected assets and expected lifetime. Explain applicability, controls and implementation across both parts of Annex I. Justify every non-applicable requirement. |
| 4. Support period; Article 13(8), (19) | No product support record | Record expected use, user expectations, component lifetimes, rationale and end date. Normally at least five years; if expected use is shorter, support must correspond to that period. Show at least month and year at purchase. |
| 5. Standards and other solutions | Local policy rules | Identify applicable harmonised standards, common specifications or certification schemes, editions and portions applied; document alternative solutions and other specifications for gaps. |
| 6. Test reports | Static checks, diagnostics and gate results | Link repeatable tests of the delivered product **and** vulnerability handling processes, with environment, expected and actual results, dates, exceptions and retests. |
| 7. EU declaration of conformity | Not generated | After the applicable Article 32 assessment, retain the signed declaration under Article 28 and Annex V. Supply the full declaration or the Annex VI simplified form with the exact full-text URL. |

## Delivery priorities

### P0 - Establish scope and reporting now

**Owners: product lead, compliance lead and product security response team.** Start independently of tool development.

- Record the manufacturer, EU market placement, connectivity, exclusions, product boundary, classification and chosen conformity route. Distinguish software supplied to customers from an internal deployment and customer-managed z/OS services. Do not infer scope or classification from the programming language or industry.
- Article 14 has applied since **11 September 2026**. General application starts **11 December 2027**. For products placed on the market earlier, assess substantial modifications from that date; Article 14 still covers earlier in-scope products (Articles 69 and 71).
- Link each release to the existing response process. Record awareness time, affected versions, decision maker, impact, mitigations, notices to users and submission receipts. A static finding alone establishes neither active exploitation nor a severe incident. Do not auto-file reports or wait for a fresh scan.

For an actively exploited vulnerability or a severe incident affecting product security, track the early warning and notification to the coordinating CSIRT and ENISA via the single reporting platform **without undue delay**, within 24 and 72 hours of awareness respectively. Track the distinct final reports: within 14 days of a corrective or mitigating measure becoming available for a vulnerability, or within one month of the incident notification for an incident. Record when required information was already provided and any requests for intermediate reports (Articles 14 and 16).

**Acceptance:** Rehearse both scenarios on a previously released version. The response team can locate affected builds and contacts, calculate deadlines from the correct events and retain the decision and evidence without depending on CI.

### P1 - Make a full scan attributable to a release

**Owners: core maintainers and release engineering.** First engineering milestone.

1. Add an opt-in release manifest alongside the existing [CLI reports](packages/cbom-core/src/cbom_core/cli.py). Require explicit product/version, build ID, revision, shipped artifact digest, real UTC scan time, scanner/plugin versions, effective policy, baseline and report digests. Preserve deterministic CBOM output: its `1970-01-01` timestamp is not the inspection date.
2. Reconcile a build or export inventory against scanned, excluded, unsupported, failed and missing inputs. For [Zowe staging](ci/zos-uss-zowe.sh), retain dataset/member identity, encoding, include resolution and environment. Report unexpected files and unresolved sites separately. Preserve source manifests when combining LPAR or subsystem evidence.
3. Record every gate's configuration and outcome, including disabled checks and simultaneous failures. Track scan completeness separately from policy results. Mark changed-file scans advisory and preserve incomplete reports for diagnosis, never as complete release evidence.

**Acceptance:** Extend [pipeline tests](packages/cbom-core/tests/test_pipeline.py) so an omitted PDS member, an unreadable file alongside a policy violation, and a delta-only run each prevent a complete status. Two identical full scans retain identical CBOMs, with independently dated manifests. A modified report fails digest verification.

### P1 - Reconcile the product SBOM with the CBOM

**Owners: build engineering and component owners.** Define the input alongside the manifest; join by release ID and artifact digest.

Annex I Part II (1) requires a commonly used, machine-readable SBOM covering **at least all top-level dependencies**. Import a build- or supplier-generated CycloneDX SBOM first. Validate its schema and separately compare it with the approved build inventory. Keep both original bills of materials; do not feed the SBOM through `--merge`.

- Use build manifests, binder maps and supplier records to distinguish delivered load modules and bundled libraries from build tools and external platform prerequisites. Record supplier, version, identifier, origin and direct dependency edges. Preserve transitive relationships when available.
- Link units to software components and cryptographic occurrences using document-scoped references. Flag ambiguous or unmatched mappings for review rather than inventing versions or treating every `library` unit as a dependency.

**Acceptance:** A fixture with a non-cryptographic direct dependency must retain it. Removing it, substituting the scanner image SBOM or supplying a different build must leave the package incomplete. Every expected direct dependency is accounted for, including a reviewed declaration if there are none.

### P2 - Connect findings to decisions, fixes and tests

**Owners: product security, z/OS engineering and QA.** Use the release and component identities above.

- Create a requirement register for Annex I Part I (1), (2)(a)-(m) and Part II (1)-(8). For each entry record applicability, rationale, risk, control, owner, evidence references, review date and residual risk. Require external evidence for areas such as availability, data minimisation and secure decommissioning. Never translate a low severity or no matches into conformity.
- Connect [SARIF fingerprints](packages/cbom-core/src/cbom_core/reporters.py) and occurrences to case records. Record affected versions, supplier advisories, exploitability assessment, upstream notification, corrective action, retest, update delivery and public advisory or justified delay. Reopen affected decisions when a dependency, configuration or relevant advisory changes.
- Extend [suppression records](packages/cbom-core/src/cbom_core/config.py) with accountable reviewer, ticket, scope, compensating controls and review deadline. Keep suppressed items visible. A suppression is neither remediation nor permission to ship a known exploitable vulnerability.

**Acceptance:** A reviewer can trace a finding through two releases to its disposition and retest. Missing evidence, expired exceptions and unresolved applicability remain visible. A simulated disclosure and update exercise supplies process test evidence independently of scanner results.

### P2 - Assemble, distribute and retain the documentation

**Owners: compliance lead, technical writers and release operations.** Pilot before general application; repeat on release and material change.

- Generate a human-readable Annex VII index and machine-readable manifest. Mark each item `missing`, `needs review`, `reviewed` or `not applicable` with justification. Link approved external records by version and digest. Separate pre-assessment review from the final signed declaration. Never generate an automatic conformity verdict.
- Produce a separate Annex II user guide covering product and manufacturer identity, contact and disclosure channel, purpose, security assumptions, foreseeable risks, support, secure setup, operation, change impacts, updates, automatic-update opt-out, decommissioning and applicable integrator instructions. Include the declaration link where applicable and SBOM access details if offered to users.
- Keep source excerpts, key labels, dataset names and internal case details restricted. Provide an authorised export for reasoned requests without making the SBOM public by default. Check audience and language requirements under Articles 13(18), 13(22) and 31(4).
- Archive versioned releases outside routine [CI artifact storage](ci/github-actions.yml). Keep technical documentation, declarations and user instructions available for at least ten years after market placement or through support, whichever is longer. Separately keep each security update available for at least ten years from issue or the remaining support period, whichever is longer (Article 13(9), (13), (18)).

**Acceptance:** Restore a prior release without rerunning the scanner, verify every referenced artifact and produce both a restricted authority response and a user guide with no internal-only data. A stale link, missing approval or changed artifact must be visible before release.

## PAYROLL-ZOS pilot: follow one claim

Use the existing sample as a **negative test**, not a compliant reference product.

| Step | Example record |
| --- | --- |
| Observe | [PayrollInboundTLS](samples/payroll-zos/attls/payroll.attls#L19) contains `TLSv1 On`. The CBOM links the rule to TLS 1.0. SARIF identifies `ZOS-CRYPTO-004`, fingerprint `ce6dc33eed081898350727e189f32a12`. |
| Assess | Link to Annex I Part I 2(e), confidentiality in transit. Identify the protected data and determine whether the inbound rule for port 8443 is delivered and active. The source alone cannot answer that question. |
| Verify | Ask the service owner for the effective policy and an authorised test report showing the approved transport configuration. Record the change, release, retest and reviewer, or a documented explanation of why the rule is outside the product boundary. |
| Decide | Until that evidence exists, show `needs review`. Keep the product SBOM and other missing Annex VII records marked `missing`, even if a later scan no longer reports this finding. |

The pilot succeeds when a reviewer can reproduce that chain, see what is still unknown and retrieve the exact evidence for the release. Before adopting the checklist, have the compliance owner verify the applicable product rules and any subsequent measures affecting SBOM format or technical documentation (Articles 13(24) and 31(5)).
