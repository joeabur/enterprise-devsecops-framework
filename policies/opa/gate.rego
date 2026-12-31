package devsecops.gate

import rego.v1

# Enforcement point for severity thresholds, exception expiry and supply-chain
# requirements. Python validates the policy and normalises scanner output
# before calling this policy; OPA makes the PASS/FAIL/ERROR/NOT_ASSESSED
# decision. Missing or malformed inputs fail closed.

severity_rank := {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

check_policy(name) := object.get(
	object.get(object.get(input, "policy", {}), "checks", {}), name, {},
)

check_input(name) := object.get(object.get(input, "checks", {}), name, {})

check_status(name) := object.get(check_input(name), "status", "missing")

check_detail(name) := object.get(check_input(name), "detail", "")

findings(name) := object.get(check_input(name), "findings", [])

failure_threshold(name) := check_policy(name).fail_on_severity

exceptions := object.get(object.get(input, "policy", {}), "exceptions", [])

sc_policy := object.get(object.get(input, "policy", {}), "supply_chain", {})

sbom_in := object.get(object.get(input, "supply_chain", {}), "sbom", {})

sig_in := object.get(object.get(input, "supply_chain", {}), "signature", {})

policy_check_present(name) if {
	is_object(check_policy(name))
	object.get(check_policy(name), "required", null) != null
}

valid_required(name) if {
	is_boolean(check_policy(name).required)
}

active_check(name) if {
	policy_check_present(name)
	valid_required(name)
	check_policy(name).required == true
}

valid_severity(value) if {
	_ := severity_rank[value]
}

valid_threshold(name) if {
	valid_severity(failure_threshold(name))
}

malformed_severity_findings(name) := [f |
	some f in findings(name)
	not valid_severity(f.severity)
]

exception_expired(exc) if {
	exc.expires < input.today
}

exception_active(exc) if {
	not exception_expired(exc)
}

path_matches(prefix, path) if {
	prefix == ""
}

path_matches(prefix, path) if {
	prefix != ""
	is_string(path)
	startswith(path, prefix)
}

exception_matches_finding(exc, name, f) if {
	exc.check == name
	exc.rule == f.rule
	path_matches(object.get(exc, "path_prefix", ""), f.path)
}

excepted(name, f) if {
	some exc in exceptions
	exception_matches_finding(exc, name, f)
	exception_active(exc)
}

violations(name) := [f |
	some f in findings(name)
	valid_severity(f.severity)
	severity_rank[f.severity] >= severity_rank[failure_threshold(name)]
	not excepted(name, f)
]

applied_exceptions(name) := [exc |
	some exc in exceptions
	exc.check == name
	exception_active(exc)
	count([f |
		some f in findings(name)
		exception_matches_finding(exc, name, f)
	]) > 0
]

expired_exceptions(name) := [exc |
	some exc in exceptions
	exc.check == name
	exception_expired(exc)
]

severity_counts(name) := {sev: count([f |
	some f in findings(name)
	f.severity == sev
]) |
	some sev, _ in severity_rank
}

check_decision(name) := "ERROR" if {
	not policy_check_present(name)
} else := "ERROR" if {
	not valid_required(name)
} else := "SKIPPED" if {
	check_policy(name).required == false
} else := "ERROR" if {
	check_status(name) != "ok"
} else := "ERROR" if {
	count(malformed_severity_findings(name)) > 0
} else := "ERROR" if {
	not valid_threshold(name)
} else := "FAIL" if {
	count(violations(name)) > 0
} else := "PASS"

check_reason(name) := "missing_policy_check" if {
	not policy_check_present(name)
}

check_reason(name) := "malformed_policy_check" if {
	policy_check_present(name)
	not valid_required(name)
}

check_reason(name) := "not_required" if {
	policy_check_present(name)
	valid_required(name)
	check_policy(name).required == false
}

check_reason(name) := "scanner_status_error" if {
	active_check(name)
	check_status(name) != "ok"
}

check_reason(name) := "malformed_severity" if {
	active_check(name)
	check_status(name) == "ok"
	count(malformed_severity_findings(name)) > 0
}

check_reason(name) := "malformed_threshold" if {
	active_check(name)
	check_status(name) == "ok"
	count(malformed_severity_findings(name)) == 0
	not valid_threshold(name)
}

check_reason(name) := "policy_violation" if {
	active_check(name)
	check_status(name) == "ok"
	count(malformed_severity_findings(name)) == 0
	valid_threshold(name)
	count(violations(name)) > 0
}

check_reason(name) := "ok" if {
	active_check(name)
	check_status(name) == "ok"
	count(malformed_severity_findings(name)) == 0
	valid_threshold(name)
	count(violations(name)) == 0
}

build_check(name) := {
	"decision": check_decision(name),
	"reason": check_reason(name),
	"finding_count": count(findings(name)),
	"by_severity": severity_counts(name),
	"violations": violations(name),
	"applied_exceptions": applied_exceptions(name),
	"expired_exceptions": expired_exceptions(name),
	"detail": check_detail(name),
}

checks_result := {name: build_check(name) |
	some name, _ in object.get(object.get(input, "policy", {}), "checks", {})
}

sbom_result := {"decision": "ERROR", "reason": "malformed_policy"} if {
	not is_boolean(object.get(sc_policy, "sbom_required", null))
} else := {"decision": "SKIPPED", "reason": "not_required"} if {
	sc_policy.sbom_required == false
} else := {"decision": "ERROR", "reason": "sbom_missing"} if {
	object.get(sbom_in, "status", "missing") == "missing"
} else := {"decision": "ERROR", "reason": "sbom_malformed"} if {
	sbom_in.status == "malformed"
} else := {"decision": "ERROR", "reason": "sbom_unavailable"} if {
	object.get(sbom_in, "status", "missing") != "ok"
} else := {"decision": "ERROR", "reason": "sbom_empty"} if {
	not object.get(sbom_in, "component_count", 0) > 0
} else := {"decision": "PASS", "reason": "ok"}

valid_signer(signer) if {
	is_object(signer)
	is_string(object.get(signer, "issuer", null))
	startswith(signer.issuer, "https://")
	is_string(object.get(signer, "identity_regexp", null))
	signer.identity_regexp != ""
}

valid_signers(policy) if {
	is_array(object.get(policy, "allowed_signers", null))
	count(policy.allowed_signers) > 0
	every signer in policy.allowed_signers {
		valid_signer(signer)
	}
}

signature_result := {"decision": "ERROR", "reason": "malformed_policy"} if {
	not is_boolean(object.get(sc_policy, "signature_required", null))
} else := {"decision": "SKIPPED", "reason": "not_required"} if {
	sc_policy.signature_required == false
} else := {"decision": "ERROR", "reason": "malformed_policy"} if {
	not valid_signers(sc_policy)
} else := {"decision": "PASS", "reason": "verified"} if {
	object.get(sig_in, "status", "missing") == "verified"
} else := {"decision": "FAIL", "reason": "signature_missing"} if {
	sig_in.status == "unsigned"
} else := {"decision": "FAIL", "reason": "signature_invalid"} if {
	sig_in.status == "invalid"
} else := {"decision": "NOT_ASSESSED", "reason": "signature_not_assessed"} if {
	sig_in.status == "not_assessed"
} else := {"decision": "ERROR", "reason": "signature_verification_error"}

supply_chain_result := {"sbom": sbom_result, "signature": signature_result}

all_decisions := array.concat(
	[d | some _, result in checks_result; d := result.decision],
	[sbom_result.decision, signature_result.decision],
)

overall := "ERROR" if {
	"ERROR" in all_decisions
} else := "NOT_ASSESSED" if {
	"NOT_ASSESSED" in all_decisions
} else := "FAIL" if {
	"FAIL" in all_decisions
} else := "PASS"

decision := {
	"decision": overall,
	"checks": checks_result,
	"supply_chain": supply_chain_result,
}
