#!/usr/bin/env python3

import json
import shutil
import tempfile
from pathlib import Path

import verify_stage388_authoritative_rebind as verifier


ROOT = (
    Path(__file__)
    .resolve()
    .parents[3]
)


def copy_file(src_root, dst_root, rel):
    src = src_root / rel
    dst = dst_root / rel

    dst.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    shutil.copy2(
        src,
        dst,
    )


def build_fixture():
    temp = Path(
        tempfile.mkdtemp(
            prefix=(
                "stage388-authoritative-"
                "failclosed-"
            )
        )
    )

    auth_rel = Path(
        "development/stage388/"
        "authoritative-rebind"
    )

    shutil.copytree(
        ROOT / auth_rel,
        temp / auth_rel,
    )

    baseline = json.loads(
        (
            ROOT
            / auth_rel
            / "stage388_historical_baseline.json"
        ).read_text(
            encoding="utf-8"
        )
    )

    for entry in baseline[
        "historical_files"
    ]:
        copy_file(
            ROOT,
            temp,
            entry["path"],
        )

    return temp


def write_json(path, obj):
    path.write_text(
        json.dumps(
            obj,
            sort_keys=True,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )


def require_fail(
    name,
    mutate,
):
    fixture = build_fixture()

    try:
        mutate(
            fixture
        )

        result = verifier.evaluate(
            fixture
        )

        if (
            result[
                "critical_failure_count"
            ]
            <= 0
            or result[
                "decision"
            ]
            != "fail_closed"
        ):
            raise AssertionError(
                name
                + " did not fail closed"
            )

        print(
            "PASS: "
            + name
        )

    finally:
        shutil.rmtree(
            fixture,
            ignore_errors=True,
        )


baseline = verifier.evaluate(
    ROOT
)

assert (
    baseline[
        "critical_failure_count"
    ]
    == 0
)

assert (
    baseline["decision"]
    == "authoritative_rebind_inputs_verified_reverification_pending"
)

print(
    "PASS: authoritative baseline success"
)


AUTH = Path(
    "development/stage388/"
    "authoritative-rebind"
)


def binding_path(root):
    return (
        root
        / AUTH
        / "stage388_authoritative_stage387_binding_manifest.json"
    )


def baseline_path(root):
    return (
        root
        / AUTH
        / "stage388_historical_baseline.json"
    )


def upstream(root, name):
    return (
        root
        / AUTH
        / "upstream-stage387"
        / name
    )


def mutate_binding_source_commit(root):
    path = binding_path(
        root
    )

    obj = json.loads(
        path.read_text(
            encoding="utf-8"
        )
    )

    obj[
        "stage387_authoritative"
    ][
        "source_commit"
    ] = (
        "0" * 40
    )

    write_json(
        path,
        obj,
    )


def mutate_binding_result_hash(root):
    path = binding_path(
        root
    )

    obj = json.loads(
        path.read_text(
            encoding="utf-8"
        )
    )

    obj[
        "stage387_authoritative"
    ][
        "result_sha256"
    ] = (
        "a" * 64
    )

    write_json(
        path,
        obj,
    )


def tamper_imported_result(root):
    path = upstream(
        root,
        "stage387_authoritative_interoperability_result.json",
    )

    path.write_bytes(
        path.read_bytes()
        + b"\n"
    )


def remove_imported_file(root):
    upstream(
        root,
        "stage387_authoritative_package_manifest.json",
    ).unlink()


def add_unexpected_imported_file(root):
    path = upstream(
        root,
        "unexpected.txt",
    )

    path.write_text(
        "unexpected\n",
        encoding="utf-8",
    )


def tamper_imported_sidecar(root):
    path = upstream(
        root,
        "stage387_authoritative_interoperability_result.sha256",
    )

    path.write_text(
        ("b" * 64)
        + "  "
        + "stage387_authoritative_interoperability_result.json"
        + "\n",
        encoding="utf-8",
    )


def mutate_historical_repository(root):
    path = baseline_path(
        root
    )

    obj = json.loads(
        path.read_text(
            encoding="utf-8"
        )
    )

    obj[
        "historical_repository"
    ][
        "commit"
    ] = (
        "1" * 40
    )

    write_json(
        path,
        obj,
    )


def tamper_historical_result(root):
    path = (
        root
        / "development/stage388/"
        "stage388_assessment_readiness_result.json"
    )

    path.write_bytes(
        path.read_bytes()
        + b"\n"
    )


def mutate_preservation_policy(root):
    path = baseline_path(
        root
    )

    obj = json.loads(
        path.read_text(
            encoding="utf-8"
        )
    )

    obj[
        "preservation_policy"
    ][
        "historical_result_rewrite_allowed"
    ] = True

    write_json(
        path,
        obj,
    )


def mutate_non_guarantee(root):
    path = binding_path(
        root
    )

    obj = json.loads(
        path.read_text(
            encoding="utf-8"
        )
    )

    obj[
        "non_guarantees"
    ][
        "entire_system_quantum_safe"
    ] = True

    write_json(
        path,
        obj,
    )


def premature_reverification_completion(root):
    path = binding_path(
        root
    )

    obj = json.loads(
        path.read_text(
            encoding="utf-8"
        )
    )

    obj[
        "downstream_state"
    ][
        "stage388_authoritative_reverification_completed"
    ] = True

    write_json(
        path,
        obj,
    )


def inject_private_key(root):
    path = (
        root
        / AUTH
        / "forbidden-private.pem"
    )

    path.write_text(
        "-----BEGIN PRIVATE KEY-----\n"
        "QUJDRA==\n"
        "-----END PRIVATE KEY-----\n",
        encoding="utf-8",
    )


def inject_cache_file(root):
    path = (
        root
        / AUTH
        / "__pycache__"
        / "forbidden.pyc"
    )

    path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    path.write_bytes(
        b"not-real-bytecode"
    )


def tamper_historical_contract(root):
    path = (
        root
        / "development/stage388/"
        "stage388_evidence_package_contract.json"
    )

    path.write_bytes(
        path.read_bytes()
        + b"\n"
    )


tests = (
    (
        "F01 Stage387 authoritative source commit mismatch",
        mutate_binding_source_commit,
    ),
    (
        "F02 Stage387 authoritative result SHA mismatch",
        mutate_binding_result_hash,
    ),
    (
        "F03 imported Stage387 result tampering",
        tamper_imported_result,
    ),
    (
        "F04 required imported evidence missing",
        remove_imported_file,
    ),
    (
        "F05 unexpected imported evidence present",
        add_unexpected_imported_file,
    ),
    (
        "F06 imported SHA sidecar mismatch",
        tamper_imported_sidecar,
    ),
    (
        "F07 historical Stage388 commit mismatch",
        mutate_historical_repository,
    ),
    (
        "F08 historical Stage388 result tampering",
        tamper_historical_result,
    ),
    (
        "F09 historical rewrite permission false-to-true",
        mutate_preservation_policy,
    ),
    (
        "F10 entire-system quantum-safe false-to-true",
        mutate_non_guarantee,
    ),
    (
        "F11 premature authoritative completion claim",
        premature_reverification_completion,
    ),
    (
        "F12 private-key material injection",
        inject_private_key,
    ),
    (
        "F13 Python cache injection",
        inject_cache_file,
    ),
    (
        "F14 historical Stage388 contract tampering",
        tamper_historical_contract,
    ),
)


for name, mutate in tests:
    require_fail(
        name,
        mutate,
    )


final = verifier.evaluate(
    ROOT
)

assert (
    final[
        "critical_failure_count"
    ]
    == 0
)

assert (
    final["decision"]
    == "authoritative_rebind_inputs_verified_reverification_pending"
)

print()
print(
    "PASS: all Stage388 authoritative Fail-Closed tests passed"
)

print(
    "total_negative_tests="
    + str(len(tests))
)
