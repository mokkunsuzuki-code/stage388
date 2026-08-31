#!/usr/bin/env python3

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import verify_stage388_authoritative_rebind as verifier


ROOT = (
    Path(__file__)
    .resolve()
    .parents[3]
)

AUTH = (
    ROOT
    / "development"
    / "stage388"
    / "authoritative-rebind"
)

OUTPUT = (
    AUTH
    / "stage388_authoritative_reverification_result.json"
)

SIDECAR = (
    AUTH
    / "stage388_authoritative_reverification_result.sha256"
)

FAILCLOSED = (
    AUTH
    / "test_stage388_authoritative_fail_closed.py"
)


def raw_sha(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def write_json(path, obj):
    path.write_bytes(
        (
            json.dumps(
                obj,
                sort_keys=True,
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
    )


def main():
    verification = verifier.evaluate(
        ROOT
    )

    if (
        verification.get(
            "critical_failure_count"
        )
        != 0
    ):
        raise SystemExit(
            "FAIL: authoritative input verification failed"
        )

    if (
        verification.get("decision")
        != "authoritative_rebind_inputs_verified_reverification_pending"
    ):
        raise SystemExit(
            "FAIL: unexpected authoritative input decision"
        )

    if (
        verification.get(
            "check_count"
        )
        != 25
        or verification.get(
            "passed_check_count"
        )
        != 25
        or verification.get(
            "failed_check_count"
        )
        != 0
    ):
        raise SystemExit(
            "FAIL: authoritative input check count mismatch"
        )

    env = os.environ.copy()

    env[
        "PYTHONDONTWRITEBYTECODE"
    ] = "1"

    proc = subprocess.run(
        [
            sys.executable,
            str(
                FAILCLOSED
            ),
        ],
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )

    if proc.returncode != 0:
        print(
            proc.stdout,
            end="",
        )

        raise SystemExit(
            "FAIL: authoritative Fail-Closed suite failed"
        )

    if (
        "PASS: all Stage388 authoritative Fail-Closed tests passed"
        not in proc.stdout
        or
        "total_negative_tests=14"
        not in proc.stdout
    ):
        raise SystemExit(
            "FAIL: authoritative Fail-Closed completion marker missing"
        )

    result = {
        "schema": (
            "qsp.stage388."
            "authoritative-downstream-reverification-result.v1"
        ),
        "stage": 388,
        "source_stage": 387,
        "engine": (
            "authoritative_independent_assessment_"
            "readiness_downstream_reverification"
        ),
        "decision": (
            "authoritative_independent_assessment_"
            "evidence_package_reverified"
        ),
        "verification_status": "verified",
        "checks": verification[
            "checks"
        ],
        "check_count": 25,
        "passed_check_count": 25,
        "failed_check_count": 0,
        "critical_failure_count": 0,
        "failures": [],
        "fail_closed": {
            "scenario_count": 14,
            "passed_scenario_count": 14,
            "failed_scenario_count": 0,
            "verified": True,
        },
        "stage387_authoritative": {
            "source_commit": (
                "ac9229ced84c32189530dd17f65cb50120f3a4ff"
            ),
            "source_tree": (
                "58e63ca9c3d40d70ff1bf83fe9330083843d646f"
            ),
            "decision": (
                "authoritative_pqc_multi_implementation_"
                "interoperability_verified"
            ),
            "result_sha256": (
                "e6bc2f2619159da19a499d5df53d7fa674feb99c21a19edc55ffc8f513667efb"
            ),
            "fail_closed_report_sha256": (
                "fee535829f38dca3bb6b5f62d85a8db680124c21591970fb8b78e82f49a6a532"
            ),
            "package_manifest_sha256": (
                "cec69e4c55b8b10c7bedee5b4cf3bf344fe269596c134c39fef065029e19b855"
            ),
        },
        "historical_stage388": {
            "commit": (
                "15279b5d634d8b1a9804725d18223b80193b4e9e"
            ),
            "tree": (
                "3d2f6573b7e7d1b6d8dc242dc835b0586e9a6c3d"
            ),
            "decision": (
                "independent_assessment_evidence_package_ready"
            ),
            "result_sha256": (
                "5a44f2ca7029e860c3c0a5f2c992d4df5bca897c6ab5a13343b4754e48add587"
            ),
            "canonical_package_sha256": (
                "088c44ae8e80ce068e24e7a39e2065ed280207eae53ae42e58a5dabb05673bd3"
            ),
            "rewritten": False,
        },
        "preservation": {
            "historical_stage387_record_rewritten": False,
            "historical_stage388_result_rewritten": False,
            "historical_stage388_manifest_rewritten": False,
            "historical_stage388_contract_rewritten": False,
            "append_only_authoritative_lane": True,
        },
        "input_state": {
            "binding_inputs_ready": True,
            "input_snapshot_decision": (
                "authoritative_rebind_inputs_"
                "verified_reverification_pending"
            ),
        },
        "downstream_requirements": {
            "stage389_authoritative_reverification_required": True,
            "stage390_authoritative_reverification_required": True,
        },
        "external_timestamp": {
            "authoritative_stage388_dual_timestamp_verified": False,
            "authoritative_stage388_rfc3161_verified": False,
            "authoritative_stage388_opentimestamps_verified": False,
            "next_timestamp_stage": 389,
        },
        "limitations": {
            "stage389_reverified": False,
            "stage390_reverified": False,
            "entire_system_quantum_safe": False,
            "external_assessment_completed": False,
            "formal_certification": False,
            "system_wide_formal_acceptance": False,
            "pipeline_completed": False,
            "public_release_allowed": False,
        },
    }

    write_json(
        OUTPUT,
        result,
    )

    SIDECAR.write_text(
        raw_sha(OUTPUT)
        + "  "
        + OUTPUT.relative_to(
            ROOT
        ).as_posix()
        + "\n",
        encoding="utf-8",
    )

    print(
        "decision="
        + result["decision"]
    )

    print(
        "verification_status="
        + result["verification_status"]
    )

    print(
        "check_count=25"
    )

    print(
        "fail_closed_scenario_count=14"
    )

    print(
        "result_sha256="
        + raw_sha(OUTPUT)
    )

    print(
        "result_sidecar_sha256="
        + raw_sha(SIDECAR)
    )

    print(
        "STAGE388_AUTHORITATIVE_RESULT_GENERATION=PASS"
    )


if __name__ == "__main__":
    main()
