package devsecops.gate_test

import rego.v1

import data.devsecops.gate

ok_run := {"status": "ok", "detail": "", "findings": []}

ok_checks := {
	"secret": ok_run,
	"sast": ok_run,
	"sca": ok_run,
	"iac": ok_run,
	"container": ok_run,
}

base_policy := {
	"version": 1,
	"checks": {
		"secret": {"required": true, "fail_on_severity": "high"},
		"sast": {"required": true, "fail_on_severity": "high"},
		"sca": {"required": true, "fail_on_severity": "high"},
		"iac": {"required": true, "fail_on_severity": "high"},
		"container": {"required": true, "fail_on_severity": "critical"},
	},
	"supply_chain": {
		"sbom_required": true,
		"signature_required": true,
		"allowed_signers": [
			{
				"issuer": "https://token.actions.githubusercontent.com",
				"identity_regexp": "^https://github\\.com/example/repo/.*$",
			},
			{
				"issuer": "https://gitlab.com",
				"identity_regexp": "^https://gitlab\\.com/example/repo//\\.gitlab-ci\\.yml@refs/(heads|tags)/.+$",
			},
		],
	},
	"exceptions": [],
}

default_supply := {"sbom": {"status": "ok", "component_count": 2}, "signature": {"status": "verified"}}

compose(policy, checks, exceptions, supply) := {
	"today": "2026-12-29",
	"policy": object.union(policy, {"exceptions": exceptions}),
	"checks": checks,
	"supply_chain": supply,
}

make_input(checks, exceptions) := compose(base_policy, checks, exceptions, default_supply)

finding(check, rule, severity, path) := {
	"check": check,
	"rule": rule,
	"severity": severity,
	"path": path,
	"message": "",
}

with_check(name, value) := object.union({k: v | some k, v in ok_checks; k != name}, {name: value})

run_with_finding(f) := with_check("sca", {"status": "ok", "detail": "", "findings": [f]})

exception(id, check, rule, prefix, expires) := {
	"id": id,
	"check": check,
	"rule": rule,
	"path_prefix": prefix,
	"owner": "security-team",
	"reason": "upgrade tracked",
	"expires": expires,
}

test_clean_run_passes if {
	out := gate.decision with input as make_input(ok_checks, [])
	out.decision == "PASS"
	out.checks.sca.decision == "PASS"
	out.supply_chain.sbom.decision == "PASS"
	out.supply_chain.signature.decision == "PASS"
}

test_finding_at_threshold_fails if {
	f := finding("sca", "CVE-2026-0001", "high", "examples/demo-app/requirements.txt")
	out := gate.decision with input as make_input(run_with_finding(f), [])
	out.decision == "FAIL"
	out.checks.sca.decision == "FAIL"
	out.checks.sca.reason == "policy_violation"
	count(out.checks.sca.violations) == 1
}

test_finding_above_threshold_fails if {
	f := finding("sca", "CVE-2026-0002", "critical", "lock.txt")
	out := gate.decision with input as make_input(run_with_finding(f), [])
	out.checks.sca.decision == "FAIL"
}

test_finding_below_threshold_passes if {
	f := finding("sca", "CVE-2026-0003", "medium", "lock.txt")
	out := gate.decision with input as make_input(run_with_finding(f), [])
	out.decision == "PASS"
	count(out.checks.sca.violations) == 0
	out.checks.sca.finding_count == 1
	out.checks.sca.by_severity.medium == 1
}

test_unexpired_exception_suppresses if {
	f := finding("sca", "CVE-2026-0001", "high", "examples/demo-app/requirements.txt")
	exc := exception("EXC-1", "sca", "CVE-2026-0001", "", "2026-12-29")
	out := gate.decision with input as make_input(run_with_finding(f), [exc])
	out.decision == "PASS"
	out.checks.sca.decision == "PASS"
	count(out.checks.sca.violations) == 0
	count(out.checks.sca.applied_exceptions) == 1
	out.checks.sca.applied_exceptions[0].id == "EXC-1"
}

test_future_exception_suppresses_with_path_prefix if {
	f := finding("sca", "CVE-2026-0001", "high", "examples/demo-app/requirements.txt")
	exc := exception("EXC-2", "sca", "CVE-2026-0001", "examples/demo-app/", "2027-01-31")
	out := gate.decision with input as make_input(run_with_finding(f), [exc])
	out.checks.sca.decision == "PASS"
	count(out.checks.sca.applied_exceptions) == 1
}

test_expired_exception_is_not_honoured if {
	f := finding("sca", "CVE-2026-0001", "high", "examples/demo-app/requirements.txt")
	exc := exception("EXC-3", "sca", "CVE-2026-0001", "", "2026-12-28")
	out := gate.decision with input as make_input(run_with_finding(f), [exc])
	out.decision == "FAIL"
	out.checks.sca.decision == "FAIL"
	count(out.checks.sca.applied_exceptions) == 0
	count(out.checks.sca.expired_exceptions) == 1
	out.checks.sca.expired_exceptions[0].id == "EXC-3"
}

test_exception_for_wrong_check_does_not_suppress if {
	f := finding("sca", "CVE-2026-0001", "high", "lock.txt")
	exc := exception("EXC-4", "container", "CVE-2026-0001", "", "2027-01-31")
	out := gate.decision with input as make_input(run_with_finding(f), [exc])
	out.checks.sca.decision == "FAIL"
	count(out.checks.sca.applied_exceptions) == 0
}

test_exception_for_wrong_rule_does_not_suppress if {
	f := finding("sca", "CVE-2026-0001", "high", "lock.txt")
	exc := exception("EXC-5", "sca", "CVE-2026-9999", "", "2027-01-31")
	out := gate.decision with input as make_input(run_with_finding(f), [exc])
	out.checks.sca.decision == "FAIL"
	count(out.checks.sca.applied_exceptions) == 0
}

test_exception_for_wrong_path_does_not_suppress if {
	f := finding("sca", "CVE-2026-0001", "high", "other/lock.txt")
	exc := exception("EXC-6", "sca", "CVE-2026-0001", "examples/demo-app/", "2027-01-31")
	out := gate.decision with input as make_input(run_with_finding(f), [exc])
	out.checks.sca.decision == "FAIL"
	count(out.checks.sca.applied_exceptions) == 0
}

test_missing_scanner_status_is_error if {
	checks := with_check("sca", {"detail": "", "findings": []})
	out := gate.decision with input as make_input(checks, [])
	out.decision == "ERROR"
	out.checks.sca.decision == "ERROR"
	out.checks.sca.reason == "scanner_status_error"
}

test_scanner_error_is_not_suppressed_by_exception if {
	checks := with_check("sca", {
		"status": "error",
		"detail": "trivy exited with code 2",
		"findings": [finding("sca", "CVE-2026-0001", "high", "lock.txt")],
	})
	exc := exception("EXC-7", "sca", "CVE-2026-0001", "", "2027-01-31")
	out := gate.decision with input as make_input(checks, [exc])
	out.decision == "ERROR"
	out.checks.sca.decision == "ERROR"
	out.checks.sca.detail == "trivy exited with code 2"
}

test_malformed_severity_is_error if {
	f := finding("sca", "CVE-2026-0001", "urgent", "lock.txt")
	out := gate.decision with input as make_input(run_with_finding(f), [])
	out.decision == "ERROR"
	out.checks.sca.decision == "ERROR"
	out.checks.sca.reason == "malformed_severity"
}

test_malformed_threshold_is_error if {
	bad_policy := object.union(base_policy, {
		"checks": object.union(base_policy.checks, {
			"sca": {"required": true, "fail_on_severity": "severe"},
		}),
	})
	out := gate.decision with input as compose(bad_policy, ok_checks, [], default_supply)
	out.decision == "ERROR"
	out.checks.sca.decision == "ERROR"
	out.checks.sca.reason == "malformed_threshold"
}

test_non_required_check_is_skipped_and_ignored if {
	checks := with_check("iac", {"status": "error", "detail": "scanner crashed", "findings": []})
	policy := object.union(base_policy, {
		"checks": object.union(base_policy.checks, {
			"iac": {"required": false, "fail_on_severity": "high"},
		}),
	})
	out := gate.decision with input as compose(policy, checks, [], default_supply)
	out.checks.iac.decision == "SKIPPED"
	out.checks.iac.reason == "not_required"
	out.decision == "PASS"
}

test_missing_sbom_is_error if {
	supply := object.union(default_supply, {"sbom": {"status": "missing"}})
	out := gate.decision with input as compose(base_policy, ok_checks, [], supply)
	out.decision == "ERROR"
	out.supply_chain.sbom.decision == "ERROR"
	out.supply_chain.sbom.reason == "sbom_missing"
}

test_empty_sbom_is_error if {
	supply := object.union(default_supply, {
		"sbom": {"status": "ok", "component_count": 0},
	})
	out := gate.decision with input as compose(base_policy, ok_checks, [], supply)
	out.decision == "ERROR"
	out.supply_chain.sbom.reason == "sbom_empty"
}

test_unsigned_image_fails_gate if {
	supply := object.union(default_supply, {"signature": {"status": "unsigned"}})
	out := gate.decision with input as compose(base_policy, ok_checks, [], supply)
	out.decision == "FAIL"
	out.supply_chain.signature.decision == "FAIL"
	out.supply_chain.signature.reason == "signature_missing"
}

test_signature_not_assessed_is_not_pass if {
	supply := object.union(default_supply, {"signature": {"status": "not_assessed"}})
	out := gate.decision with input as compose(base_policy, ok_checks, [], supply)
	out.decision == "NOT_ASSESSED"
	out.supply_chain.signature.decision == "NOT_ASSESSED"
}

test_signature_tool_error_is_error if {
	supply := object.union(default_supply, {"signature": {"status": "error"}})
	out := gate.decision with input as compose(base_policy, ok_checks, [], supply)
	out.decision == "ERROR"
	out.supply_chain.signature.reason == "signature_verification_error"
}

test_wrong_identity_signature_is_invalid if {
	supply := object.union(default_supply, {"signature": {"status": "invalid"}})
	out := gate.decision with input as compose(base_policy, ok_checks, [], supply)
	out.decision == "FAIL"
	out.supply_chain.signature.decision == "FAIL"
	out.supply_chain.signature.reason == "signature_invalid"
}

test_null_signers_is_malformed_policy if {
	bad_policy := object.union(base_policy, {
		"supply_chain": {
			"sbom_required": true,
			"signature_required": true,
			"allowed_signers": null,
		},
	})
	out := gate.decision with input as compose(bad_policy, ok_checks, [], default_supply)
	out.decision == "ERROR"
	out.supply_chain.signature.decision == "ERROR"
	out.supply_chain.signature.reason == "malformed_policy"
}

test_empty_signers_is_malformed_policy if {
	bad_policy := object.union(base_policy, {
		"supply_chain": object.union(base_policy.supply_chain, {"allowed_signers": []}),
	})
	out := gate.decision with input as compose(bad_policy, ok_checks, [], default_supply)
	out.decision == "ERROR"
	out.supply_chain.signature.reason == "malformed_policy"
}

test_non_https_signer_issuer_is_malformed_policy if {
	bad_policy := object.union(base_policy, {
		"supply_chain": object.union(base_policy.supply_chain, {
			"allowed_signers": [{"issuer": "http://gitlab.com", "identity_regexp": "^x$"}],
		}),
	})
	out := gate.decision with input as compose(bad_policy, ok_checks, [], default_supply)
	out.decision == "ERROR"
	out.supply_chain.signature.reason == "malformed_policy"
}

test_error_takes_precedence_over_fail if {
	f := finding("sca", "CVE-2026-0001", "high", "lock.txt")
	checks := run_with_finding(f)
	checks2 := object.union({k: v | some k, v in checks; k != "iac"}, {
		"iac": {"status": "error", "detail": "boom", "findings": []},
	})
	out := gate.decision with input as make_input(checks2, [])
	out.checks.sca.decision == "FAIL"
	out.checks.iac.decision == "ERROR"
	out.decision == "ERROR"
}

test_container_uses_critical_threshold if {
	f := finding("container", "CVE-2026-0004", "high", "python:3.12-slim")
	checks := with_check("container", {"status": "ok", "detail": "", "findings": [f]})
	out := gate.decision with input as make_input(checks, [])
	out.checks.container.decision == "PASS"

	f2 := finding("container", "CVE-2026-0005", "critical", "python:3.12-slim")
	checks2 := with_check("container", {"status": "ok", "detail": "", "findings": [f2]})
	out2 := gate.decision with input as make_input(checks2, [])
	out2.checks.container.decision == "FAIL"
}
