#!/usr/bin/env python3

import argparse
import hashlib
import json
import re
from pathlib import Path


EXPECTED_BINDING_SHA = (
    "06ebac0d1d8b1baba1187a3a8aa8c1c2653680f8ca5cf09c5644efc485ce4758"
)

EXPECTED_BASELINE_SHA = (
    "2dec91c017718cb76bed24f652bad60945d5229fe3ccad50e016fa2bb708b9d6"
)

EXPECTED_STAGE387_COMMIT = (
    "ac9229ced84c32189530dd17f65cb50120f3a4ff"
)

EXPECTED_STAGE387_TREE = (
    "58e63ca9c3d40d70ff1bf83fe9330083843d646f"
)

EXPECTED_STAGE387_WORKFLOW_SHA = (
    "bd7819d83f26811a0dcdd9b6bca4f2de8a70f533f0e83f483289330004614c54"
)

EXPECTED_STAGE387_RESULT_SHA = (
    "e6bc2f2619159da19a499d5df53d7fa674feb99c21a19edc55ffc8f513667efb"
)

EXPECTED_STAGE387_FAILCLOSED_SHA = (
    "fee535829f38dca3bb6b5f62d85a8db680124c21591970fb8b78e82f49a6a532"
)

EXPECTED_STAGE387_PACKAGE_SHA = (
    "cec69e4c55b8b10c7bedee5b4cf3bf344fe269596c134c39fef065029e19b855"
)

EXPECTED_STAGE388_COMMIT = (
    "15279b5d634d8b1a9804725d18223b80193b4e9e"
)

EXPECTED_STAGE388_TREE = (
    "3d2f6573b7e7d1b6d8dc242dc835b0586e9a6c3d"
)

EXPECTED_HISTORICAL_RESULT_SHA = (
    "5a44f2ca7029e860c3c0a5f2c992d4df5bca897c6ab5a13343b4754e48add587"
)

EXPECTED_HISTORICAL_PACKAGE_SHA = (
    "088c44ae8e80ce068e24e7a39e2065ed280207eae53ae42e58a5dabb05673bd3"
)

EXPECTED_UPSTREAM = {
    "stage387_authoritative_fail_closed_report.json":
        "fee535829f38dca3bb6b5f62d85a8db680124c21591970fb8b78e82f49a6a532",

    "stage387_authoritative_fail_closed_report.sha256":
        "eb26d41f055c8b99b15b5e1c5cc7f9b7e5ddb3f22229ec0eefc1b82ebb050936",

    "stage387_authoritative_interoperability_baseline.json":
        "e2ff1936e23b66cb49cffab10918a2046dbc90df3a9d3a7697ffea50da3089e9",

    "stage387_authoritative_interoperability_baseline.sha256":
        "c7e668b316aee99a940dd4bf6c2bfa4ff71e1c273b6e003b666517b19a079a7f",

    "stage387_authoritative_interoperability_result.json":
        "e6bc2f2619159da19a499d5df53d7fa674feb99c21a19edc55ffc8f513667efb",

    "stage387_authoritative_interoperability_result.sha256":
        "b80d919e2cd08260686e77ad83996c4927db0155be5c23b2767efe23e7f7764d",

    "stage387_authoritative_package_manifest.json":
        "cec69e4c55b8b10c7bedee5b4cf3bf344fe269596c134c39fef065029e19b855",

    "stage387_authoritative_package_manifest.sha256":
        "3a15e149699d12cbb4323357839bf312749a95b5e9b40b3a16f96eb22e2cbcc8",

    "stage387_authoritative_stage386_binding_manifest.json":
        "4267797adf1ffa6378b6f587a2feaab62dcdf9295b983bf49b0267fe33a929ca",

    "stage387_authoritative_stage386_binding_manifest.sha256":
        "d46e7bb4ab6b3b2fc0cf7a26e762e911fedf8db4fc7b477b3d391040bef3d954",
}


PRIVATE_PATTERNS = (
    re.compile(
        rb"^-----BEGIN PRIVATE KEY-----\r?$",
        re.MULTILINE,
    ),
    re.compile(
        rb"^-----BEGIN ENCRYPTED PRIVATE KEY-----\r?$",
        re.MULTILINE,
    ),
    re.compile(
        rb"^-----BEGIN RSA PRIVATE KEY-----\r?$",
        re.MULTILINE,
    ),
    re.compile(
        rb"^-----BEGIN EC PRIVATE KEY-----\r?$",
        re.MULTILINE,
    ),
    re.compile(
        rb"^-----BEGIN OPENSSH PRIVATE KEY-----\r?$",
        re.MULTILINE,
    ),
)


def sha256(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def read_json(path):
    return json.loads(
        path.read_text(
            encoding="utf-8"
        )
    )


def sidecar_matches(target, sidecar):
    try:
        parts = sidecar.read_text(
            encoding="utf-8"
        ).strip().split()

        if not parts:
            return False

        return parts[0].lower() == sha256(
            target
        )

    except Exception:
        return False


def evaluate(root):
    root = Path(root).resolve()

    auth = (
        root
        / "development"
        / "stage388"
        / "authoritative-rebind"
    )

    upstream = (
        auth
        / "upstream-stage387"
    )

    binding_path = (
        auth
        / "stage388_authoritative_stage387_binding_manifest.json"
    )

    binding_sidecar = (
        auth
        / "stage388_authoritative_stage387_binding_manifest.sha256"
    )

    baseline_path = (
        auth
        / "stage388_historical_baseline.json"
    )

    baseline_sidecar = (
        auth
        / "stage388_historical_baseline.sha256"
    )

    historical_result_path = (
        root
        / "development"
        / "stage388"
        / "stage388_assessment_readiness_result.json"
    )

    checks = {}
    failures = []

    def add(name, value):
        value = bool(value)
        checks[name] = value

        if not value:
            failures.append(name)

    add(
        "binding_manifest_present",
        binding_path.is_file(),
    )

    add(
        "historical_baseline_present",
        baseline_path.is_file(),
    )

    if not binding_path.is_file() or not baseline_path.is_file():
        return {
            "stage": 388,
            "engine": "stage388_authoritative_downstream_reverification",
            "decision": "fail_closed",
            "verification_status": "failed",
            "checks": checks,
            "check_count": len(checks),
            "passed_check_count": sum(checks.values()),
            "failed_check_count": len(failures),
            "critical_failure_count": len(failures),
            "failures": failures,
        }

    add(
        "binding_manifest_raw_sha256_exact",
        sha256(binding_path)
        == EXPECTED_BINDING_SHA,
    )

    add(
        "historical_baseline_raw_sha256_exact",
        sha256(baseline_path)
        == EXPECTED_BASELINE_SHA,
    )

    add(
        "binding_sidecar_valid",
        binding_sidecar.is_file()
        and sidecar_matches(
            binding_path,
            binding_sidecar,
        ),
    )

    add(
        "baseline_sidecar_valid",
        baseline_sidecar.is_file()
        and sidecar_matches(
            baseline_path,
            baseline_sidecar,
        ),
    )

    try:
        binding = read_json(
            binding_path
        )
    except Exception:
        binding = {}

    try:
        baseline = read_json(
            baseline_path
        )
    except Exception:
        baseline = {}

    add(
        "binding_schema_valid",
        binding.get("schema")
        == "qsp.stage388.authoritative-stage387-binding-manifest.v1"
        and binding.get("stage") == 388
        and binding.get("source_stage") == 387
        and binding.get("binding_mode")
        == "append_only",
    )

    stage387 = binding.get(
        "stage387_authoritative",
        {},
    )

    add(
        "stage387_authoritative_identity_valid",
        stage387.get("source_commit")
        == EXPECTED_STAGE387_COMMIT
        and stage387.get("source_tree")
        == EXPECTED_STAGE387_TREE
        and stage387.get("workflow_sha256")
        == EXPECTED_STAGE387_WORKFLOW_SHA
        and stage387.get("decision")
        == "authoritative_pqc_multi_implementation_interoperability_verified"
        and stage387.get("verification_status")
        == "verified",
    )

    add(
        "stage387_authoritative_primary_hashes_valid",
        stage387.get("result_sha256")
        == EXPECTED_STAGE387_RESULT_SHA
        and stage387.get(
            "fail_closed_report_sha256"
        )
        == EXPECTED_STAGE387_FAILCLOSED_SHA
        and stage387.get(
            "package_manifest_sha256"
        )
        == EXPECTED_STAGE387_PACKAGE_SHA,
    )

    actual_upstream_names = set()

    if upstream.is_dir():
        actual_upstream_names = {
            path.name
            for path in upstream.iterdir()
            if path.is_file()
        }

    add(
        "imported_evidence_exact_file_set_valid",
        actual_upstream_names
        == set(EXPECTED_UPSTREAM),
    )

    add(
        "imported_evidence_count_valid",
        binding.get(
            "imported_public_evidence_count"
        )
        == 10
        and len(
            binding.get(
                "imported_public_evidence",
                [],
            )
        )
        == 10,
    )

    imported_entries = {
        entry.get("path"): entry.get(
            "sha256"
        )
        for entry in binding.get(
            "imported_public_evidence",
            [],
        )
        if isinstance(
            entry,
            dict,
        )
    }

    expected_entry_map = {
        (
            "upstream-stage387/"
            + name
        ): expected_sha
        for name, expected_sha
        in EXPECTED_UPSTREAM.items()
    }

    add(
        "binding_imported_evidence_entries_valid",
        imported_entries
        == expected_entry_map,
    )

    imported_hashes_valid = True

    for name, expected_sha in (
        EXPECTED_UPSTREAM.items()
    ):
        path = upstream / name

        if (
            not path.is_file()
            or sha256(path)
            != expected_sha
        ):
            imported_hashes_valid = False
            break

    add(
        "imported_evidence_raw_hashes_valid",
        imported_hashes_valid,
    )

    imported_sidecars_valid = True

    for base in (
        "stage387_authoritative_fail_closed_report",
        "stage387_authoritative_interoperability_baseline",
        "stage387_authoritative_interoperability_result",
        "stage387_authoritative_package_manifest",
        "stage387_authoritative_stage386_binding_manifest",
    ):
        target = (
            upstream
            / (base + ".json")
        )

        sidecar = (
            upstream
            / (base + ".sha256")
        )

        if (
            not target.is_file()
            or not sidecar.is_file()
            or not sidecar_matches(
                target,
                sidecar,
            )
        ):
            imported_sidecars_valid = False
            break

    add(
        "imported_stage387_sidecars_valid",
        imported_sidecars_valid,
    )

    stage387_result_path = (
        upstream
        / "stage387_authoritative_interoperability_result.json"
    )

    try:
        stage387_result = read_json(
            stage387_result_path
        )
    except Exception:
        stage387_result = {}

    reexecution = stage387_result.get(
        "reexecution",
        {},
    )

    add(
        "stage387_authoritative_result_semantics_valid",
        stage387_result.get("decision")
        == "authoritative_pqc_multi_implementation_interoperability_verified"
        and stage387_result.get(
            "verification_status"
        )
        == "verified"
        and stage387_result.get(
            "algorithm"
        )
        == "ML-DSA-65"
        and stage387_result.get(
            "check_count"
        )
        == 28
        and stage387_result.get(
            "passed_check_count"
        )
        == 28
        and stage387_result.get(
            "failed_check_count"
        )
        == 0
        and stage387_result.get(
            "critical_failure_count"
        )
        == 0
        and reexecution.get(
            "openssl_mldsa65_verified"
        )
        is True
        and reexecution.get(
            "circl_mldsa65_verified"
        )
        is True
        and reexecution.get(
            "cross_implementation_result_match"
        )
        is True,
    )

    historical_repo = baseline.get(
        "historical_repository",
        {},
    )

    add(
        "historical_stage388_repository_binding_valid",
        historical_repo.get("commit")
        == EXPECTED_STAGE388_COMMIT
        and historical_repo.get("tree")
        == EXPECTED_STAGE388_TREE,
    )

    historical_result = baseline.get(
        "historical_result",
        {},
    )

    add(
        "historical_stage388_result_binding_valid",
        historical_result.get(
            "decision"
        )
        == "independent_assessment_evidence_package_ready"
        and historical_result.get(
            "verification_status"
        )
        == "verified"
        and historical_result.get(
            "critical_failure_count"
        )
        == 0
        and historical_result.get(
            "result_sha256"
        )
        == EXPECTED_HISTORICAL_RESULT_SHA
        and historical_result.get(
            "canonical_package_sha256"
        )
        == EXPECTED_HISTORICAL_PACKAGE_SHA,
    )

    try:
        historical_live = read_json(
            historical_result_path
        )
    except Exception:
        historical_live = {}

    add(
        "historical_stage388_result_semantics_valid",
        historical_result_path.is_file()
        and sha256(
            historical_result_path
        )
        == EXPECTED_HISTORICAL_RESULT_SHA
        and historical_live.get(
            "decision"
        )
        == "independent_assessment_evidence_package_ready"
        and historical_live.get(
            "verification_status"
        )
        == "verified"
        and historical_live.get(
            "critical_failure_count"
        )
        == 0
        and historical_live.get(
            "source_commit"
        )
        == "739cea647de6d64313be7be874a7aaa0295bc05e",
    )

    historical_entries = baseline.get(
        "historical_files",
        [],
    )

    add(
        "historical_stage388_file_count_valid",
        baseline.get(
            "historical_file_count"
        )
        == 18
        and len(
            historical_entries
        )
        == 18,
    )

    historical_hashes_valid = True

    for entry in historical_entries:
        if not isinstance(
            entry,
            dict,
        ):
            historical_hashes_valid = False
            break

        rel = entry.get("path")
        expected_sha = entry.get(
            "sha256"
        )

        if not rel or not expected_sha:
            historical_hashes_valid = False
            break

        path = root / rel

        if (
            not path.is_file()
            or sha256(path)
            != expected_sha
        ):
            historical_hashes_valid = False
            break

    add(
        "historical_stage388_files_byte_preserved",
        historical_hashes_valid,
    )

    preservation = baseline.get(
        "preservation_policy",
        {},
    )

    add(
        "append_only_preservation_policy_valid",
        preservation.get(
            "append_only_authoritative_lane"
        )
        is True
        and preservation.get(
            "historical_result_rewrite_allowed"
        )
        is False
        and preservation.get(
            "historical_manifest_rewrite_allowed"
        )
        is False
        and preservation.get(
            "historical_contract_rewrite_allowed"
        )
        is False,
    )

    downstream = binding.get(
        "downstream_state",
        {},
    )

    rebind_state = baseline.get(
        "authoritative_rebind_state",
        {},
    )

    add(
        "authoritative_reverification_pending_state_valid",
        downstream.get(
            "binding_inputs_ready"
        )
        is True
        and downstream.get(
            "stage388_authoritative_reverification_completed"
        )
        is False
        and downstream.get(
            "stage388_authoritative_result_issued"
        )
        is False
        and rebind_state.get(
            "stage387_authoritative_binding_created"
        )
        is True
        and rebind_state.get(
            "stage388_authoritative_reverification_completed"
        )
        is False
        and rebind_state.get(
            "authoritative_result_issued"
        )
        is False,
    )

    non_guarantees = binding.get(
        "non_guarantees",
        {},
    )

    required_false = (
        "entire_system_quantum_safe",
        "external_assessment_completed",
        "formal_certification",
        "system_wide_formal_acceptance",
        "pipeline_completed",
    )

    add(
        "non_guarantees_preserved",
        all(
            non_guarantees.get(
                key
            )
            is False
            for key in required_false
        ),
    )

    private_violation = False
    cache_violation = False

    if auth.is_dir():
        for path in auth.rglob("*"):
            if not path.is_file():
                continue

            if (
                path.suffix == ".pyc"
                or "__pycache__"
                in path.parts
            ):
                cache_violation = True

            data = path.read_bytes()

            if any(
                pattern.search(data)
                for pattern
                in PRIVATE_PATTERNS
            ):
                private_violation = True

    add(
        "authoritative_lane_private_key_boundary_clean",
        not private_violation,
    )

    add(
        "authoritative_lane_cache_boundary_clean",
        not cache_violation,
    )

    critical = len(
        failures
    )

    success = (
        critical == 0
    )

    return {
        "schema": (
            "qsp.stage388."
            "authoritative-rebind-verification.v1"
        ),
        "stage": 388,
        "source_stage": 387,
        "engine": (
            "stage388_authoritative_"
            "downstream_reverification"
        ),
        "decision": (
            "authoritative_rebind_inputs_verified_reverification_pending"
            if success
            else "fail_closed"
        ),
        "verification_status": (
            "verified"
            if success
            else "failed"
        ),
        "checks": checks,
        "check_count": len(
            checks
        ),
        "passed_check_count": sum(
            1
            for value
            in checks.values()
            if value
        ),
        "failed_check_count": critical,
        "critical_failure_count": critical,
        "failures": failures,
        "stage387_authoritative": {
            "source_commit":
                EXPECTED_STAGE387_COMMIT,
            "result_sha256":
                EXPECTED_STAGE387_RESULT_SHA,
            "fail_closed_report_sha256":
                EXPECTED_STAGE387_FAILCLOSED_SHA,
            "package_manifest_sha256":
                EXPECTED_STAGE387_PACKAGE_SHA,
        },
        "historical_stage388": {
            "commit":
                EXPECTED_STAGE388_COMMIT,
            "result_sha256":
                EXPECTED_HISTORICAL_RESULT_SHA,
            "canonical_package_sha256":
                EXPECTED_HISTORICAL_PACKAGE_SHA,
            "rewritten": False,
        },
        "limitations": {
            "authoritative_stage388_result_issued":
                False,
            "stage389_reverified":
                False,
            "stage390_reverified":
                False,
            "entire_system_quantum_safe":
                False,
            "external_assessment_completed":
                False,
            "formal_certification":
                False,
            "system_wide_formal_acceptance":
                False,
            "pipeline_completed":
                False,
        },
    }


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "--root",
        default=str(
            Path(__file__)
            .resolve()
            .parents[3]
        ),
    )

    args = parser.parse_args()

    result = evaluate(
        args.root
    )

    print(
        json.dumps(
            result,
            sort_keys=True,
            indent=2,
        )
    )

    if (
        result[
            "critical_failure_count"
        ]
        != 0
    ):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
