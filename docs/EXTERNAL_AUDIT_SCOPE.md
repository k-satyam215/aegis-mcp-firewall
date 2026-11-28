# Independent Aegis security audit scope

This scope helps an independent security assessor estimate and perform a review of Aegis. It is not an audit report or certification. The target should be the exact tagged source commit and wheel the assessor receives; record both hashes in the final report.

## System under review

- Aegis MCP STDIO proxy and Python policy library (`aegis-fw`, currently version 0.2.6).
- Shipped YAML policy, resource extraction/canonicalization, provenance tracking, approval manager, JSONL audit redaction, and proxy lifecycle/protocol handling.
- The stated trust boundaries and exclusions in [THREAT_MODEL.md](../THREAT_MODEL.md).
- The supported upstream filesystem MCP server integration and current GitHub Actions workflow.

## Questions for the assessor

1. Can any client request reach an upstream side effect without an applicable explicit policy decision?
2. Can path/resource extraction, canonicalization, multi-resource requests, symbolic links, Windows path forms, or nested/case-varied arguments bypass a deny or workspace boundary?
3. Can malformed, deeply nested, oversized, reordered, duplicated, cancelled, or late JSON-RPC messages bypass checks, corrupt response correlation, or cause a practical denial of service?
4. Can approval identifiers be guessed, replayed, substituted across actions/sessions/principals, or race-consumed?
5. Can secret values bypass egress rules or persist in audit traces, exceptions, subprocess arguments, or inherited environment?
6. What is the measured impact of paraphrased/transformed prompt injection on the fragment-based provenance design, and which claims must be narrowed?
7. Are package build, dependency lock, CI permissions, action pinning, and release artifacts adequate for the proposed use?

## Expected work and deliverables

- Independent source review and threat-model challenge against the exact commit/hash supplied.
- Reproducible exploit proofs for confirmed findings, with severity, prerequisites, impact, and remediation.
- Coverage of the intended MCP client/server versions and OS/Python support matrix, or a clearly bounded statement of tested combinations.
- Dependency/build/release workflow review and artifact integrity checks.
- Written report with scope, exclusions, methods, findings, residual risk, and a retest result after fixes.
- Any certification language must be issued by the assessor under its own published scheme and criteria. Passing this checklist alone is not certification.

## Evidence available in this repository

- [Threat model](../THREAT_MODEL.md), [security policy](../SECURITY.md), and [internal review](../SECURITY_REVIEW.md).
- GitHub Actions test matrix, wheel smoke job, dependency audit, and official filesystem MCP integration.
- Deterministic policy tests and optional, explicitly model-specific local Ollama evaluation harness.

Do not describe the internal review, CI results, or local LLM harness as independent assurance. Share the private source with an assessor only after the repository owner selects and authorizes that recipient.
