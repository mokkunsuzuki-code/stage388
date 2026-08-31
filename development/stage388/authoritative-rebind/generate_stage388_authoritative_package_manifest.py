#!/usr/bin/env python3

import hashlib
import json
from pathlib import Path


ROOT = (
    Path(__file__)
    .resolve()
    .parents[3]
)

AUTH_REL = Path(
    "development/stage388/"
    "authoritative-rebind"
)

AUTH = ROOT / AUTH_REL

OUTPUT = (
    AUTH
    / "stage388_authoritative_package_manifest.json"
)

SIDECAR = (
    AUTH
    / "stage388_authoritative_package_manifest.sha256"
)

RESULT = (
    AUTH
    / "stage388_authoritative_reverification_result.json"
)


EXPECTED_FILES = [
    "stage388_authoritative_stage387_binding_manifest.json",
    "stage388_authoritative_stage387_binding_manifest.sha256",
    "stage388_historical_baseline.json",
    "stage388_historical_baseline.sha256",
    "verify_stage388_authoritative_rebind.py",
    "test_stage388_authoritative_fail_closed.py",
    "generate_stage388_authoritative_result.py",
    "generate_stage388_authoritative_package_manifest.py",
    "stage388_authoritative_reverification_result.json",
    "stage388_authoritative_reverification_result.sha256",

    "upstream-stage387/"
    "stage387_authoritative_fail_closed_report.json",

    "upstream-stage387/"
    "stage387_authoritative_fail_closed_report.sha256",

    "upstream-stage387/"
    "stage387_authoritative_interoperability_baseline.json",

    "upstream-stage387/"
    "stage387_authoritative_interoperability_baseline.sha256",

    "upstream-stage387/"
    "stage387_authoritative_interoperability_result.json",

    "upstream-stage387/"
    "stage387_authoritative_interoperability_result.sha256",

    "upstream-stage387/"
    "stage387_authoritative_package_manifest.json",

    "upstream-stage387/"
    "stage387_authoritative_package_manifest.sha256",

    "upstream-stage387/"
    "stage387_authoritative_stage386_binding_manifest.json",

    "upstream-stage387/"
    "stage387_authoritative_stage386_binding_manifest.sha256",
]


def raw_sha(path):
    return hashlib.sha256(
        path.read_bytes()
    ).hexdigest()


def canonical_bytes(obj):
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(
            ",",
            ":",
        ),
        ensure_ascii=False,
    ).encode("utf-8")


def main():
    if len(
        EXPECTED_FILES
    ) != 20:
        raise SystemExit(
            "FAIL: expected authoritative package must contain 20 pre-manifest files"
        )

    actual = []

    for path in AUTH.rglob("*"):
        if not path.is_file():
            continue

        rel = path.relative_to(
            AUTH
        ).as_posix()

        if rel in {
            "stage388_authoritative_package_manifest.json",
            "stage388_authoritative_package_manifest.sha256",
        }:
            continue

        if (
            path.suffix == ".pyc"
            or "__pycache__"
            in path.parts
        ):
            raise SystemExit(
                "FAIL: cache material present in authoritative package"
            )

        actual.append(
            rel
        )

    if sorted(
        actual
    ) != sorted(
        EXPECTED_FILES
    ):
        raise SystemExit(
            "FAIL: authoritative package file set mismatch\n"
            + "actual="
            + repr(
                sorted(
                    actual
                )
            )
        )

    if not RESULT.is_file():
        raise SystemExit(
            "FAIL: authoritative result missing"
        )

    result = json.loads(
        RESULT.read_text(
            encoding="utf-8"
        )
    )

    if (
        result.get("decision")
        != "authoritative_independent_assessment_evidence_package_reverified"
        or result.get(
            "verification_status"
        )
        != "verified"
        or result.get(
            "critical_failure_count"
        )
        != 0
    ):
        raise SystemExit(
            "FAIL: authoritative result semantics invalid"
        )

    entries = []

    for rel in sorted(
        EXPECTED_FILES
    ):
        path = (
            AUTH
            / rel
        )

        if not path.is_file():
            raise SystemExit(
                "FAIL: missing package input "
                + rel
            )

        entries.append(
            {
                "path": rel,
                "sha256": raw_sha(
                    path
                ),
            }
        )

    core = {
        "schema": (
            "qsp.stage388."
            "authoritative-package-manifest.v1"
        ),
        "stage": 388,
        "source_stage": 387,
        "decision": (
            "authoritative_independent_assessment_"
            "evidence_package_reverified"
        ),
        "verification_status": "verified",
        "canonicalization": {
            "algorithm": "SHA-256",
            "entry_order": (
                "lexicographic_path"
            ),
            "file_hash_mode": (
                "raw_bytes"
            ),
            "canonical_json": (
                "UTF-8 JSON sorted keys "
                "compact separators no trailing newline"
            ),
        },
        "entry_count": 20,
        "entries": entries,
        "stage387_authoritative": {
            "source_commit": (
                "ac9229ced84c32189530dd17f65cb50120f3a4ff"
            ),
            "result_sha256": (
                "e6bc2f2619159da19a499d5df53d7fa674feb99c21a19edc55ffc8f513667efb"
            ),
        },
        "historical_stage388": {
            "commit": (
                "15279b5d634d8b1a9804725d18223b80193b4e9e"
            ),
            "historical_result_sha256": (
                "5a44f2ca7029e860c3c0a5f2c992d4df5bca897c6ab5a13343b4754e48add587"
            ),
            "historical_canonical_package_sha256": (
                "088c44ae8e80ce068e24e7a39e2065ed280207eae53ae42e58a5dabb05673bd3"
            ),
            "rewritten": False,
        },
        "verification_summary": {
            "normal_checks": 25,
            "normal_checks_passed": 25,
            "fail_closed_scenarios": 14,
            "fail_closed_scenarios_passed": 14,
            "critical_failure_count": 0,
        },
        "preservation": {
            "append_only": True,
            "historical_stage388_result_rewritten": False,
            "historical_stage388_manifest_rewritten": False,
            "historical_stage388_contract_rewritten": False,
        },
        "downstream_requirements": {
            "stage389_authoritative_reverification_required": True,
            "stage390_authoritative_reverification_required": True,
        },
        "limitations": {
            "authoritative_stage388_dual_timestamp_verified": False,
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

    canonical_sha = hashlib.sha256(
        canonical_bytes(
            core
        )
    ).hexdigest()

    manifest = dict(
        core
    )

    manifest[
        "canonical_package_sha256"
    ] = canonical_sha

    OUTPUT.write_bytes(
        (
            json.dumps(
                manifest,
                sort_keys=True,
                indent=2,
                ensure_ascii=False,
            )
            + "\n"
        ).encode("utf-8")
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
        "entry_count=20"
    )

    print(
        "canonical_package_sha256="
        + canonical_sha
    )

    print(
        "package_manifest_raw_sha256="
        + raw_sha(
            OUTPUT
        )
    )

    print(
        "package_manifest_sidecar_raw_sha256="
        + raw_sha(
            SIDECAR
        )
    )

    print(
        "STAGE388_AUTHORITATIVE_PACKAGE_GENERATION=PASS"
    )


if __name__ == "__main__":
    main()
