package zerotrust.admission

import rego.v1

default allow := false

# Known typosquatted / malicious packages flagged in Syft CycloneDX SBOM
typosquat_suspects := {
	"reqeusts-oauth",
	"urllib4-crypto",
	"lodash-utils-x",
}

# 1. Policy clause completeness (fail-closed)
unmet_clauses contains "require_pinned_sha" if {
	not input.policy_clauses.require_pinned_sha
}

unmet_clauses contains "block_secrets" if {
	not input.policy_clauses.block_secrets
}

unmet_clauses contains "require_cosign_oidc" if {
	not input.policy_clauses.require_cosign_oidc
}

unmet_clauses contains "block_public_acl" if {
	not input.policy_clauses.block_public_acl
}

violations contains msg if {
	some clause in unmet_clauses
	msg := sprintf("[OPA_POLICY_GAP] Required clause %s is disabled (fail-closed).", [clause])
}

# 2. GitHub Actions immutable 40-char commit SHA pinning
violations contains msg if {
	some action in input.github_actions
	not regex.match(`^[0-9a-f]{40}$`, action.ref)
	msg := sprintf("[GH_ACTIONS_LINT] OPA-PINNED-SHA-001: %s@%s uses mutable ref instead of 40-char commit SHA (%s:%d)", [action.uses, action.ref, action.file, action.line])
}

# 3. Secret scanning (Gitleaks findings)
violations contains msg if {
	some secret in input.detected_secrets
	msg := sprintf("[GITLEAKS] %s: Hardcoded secret detected in %s:%d", [secret.rule_id, secret.file, secret.line])
}

# 4. IaC storage ACL check (Checkov CKV_AWS_20)
violations contains msg if {
	some iac in input.iac_acls
	iac.acl == "public-read"
	msg := sprintf("[CHECKOV_IAC] CKV_AWS_20: Public-read ACL on %s (%s:%d)", [iac.resource, iac.file, iac.line])
}

# 5. Syft CycloneDX SBOM typosquatting check
violations contains msg if {
	some comp in input.sbom_components
	comp.name in typosquat_suspects
	msg := sprintf("[SYFT_SBOM] SBOM-TYPOSQUAT-001: Typosquatted dependency %s (%s) detected in CycloneDX SBOM", [comp.name, comp.purl])
}

# 6. Cryptographic Cosign OIDC / SLSA provenance verification (WebCrypto ECDSA P-256)
violations contains msg if {
	input.policy_clauses.require_cosign_oidc == true
	not input.cosign.crypto_verified
	msg := sprintf("[COSIGN_OIDC] COSIGN-SIG-001: %s", [cosign_failure_reason])
}

cosign_failure_reason := input.cosign.reason if {
	input.cosign.reason
} else := "Missing or invalid ECDSA P-256 Sigstore/SLSA provenance signature"

# Final fail-closed admission decision
allow if {
	count(violations) == 0
	count(unmet_clauses) == 0
	input.cosign.crypto_verified == true
}

result := {
	"allow": allow,
	"violations": violations,
	"unmet_clauses": unmet_clauses,
	"query": "data.zerotrust.admission.result",
}
