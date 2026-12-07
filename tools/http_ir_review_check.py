#!/usr/bin/env python3
"""Rerun supplied independent checks without changing their original files."""
import argparse
import ast
import hashlib
import json
import pathlib
import shlex
import shutil
import subprocess


def hashes(directory):
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(directory.iterdir()) if p.is_file()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review-dir", required=True, type=pathlib.Path)
    parser.add_argument("--artifacts", required=True, type=pathlib.Path)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    parser.add_argument("--original-manifest", type=pathlib.Path)
    args = parser.parse_args()
    root = pathlib.Path(__file__).resolve().parents[1]
    review, artifacts, out = args.review_dir.resolve(), args.artifacts.resolve(), args.out.resolve()
    if out == review or review in out.parents:
        parser.error("Output must be outside the original review directory")
    out.mkdir(parents=True, exist_ok=True)
    original = hashes(review)
    if args.original_manifest and original != json.loads(args.original_manifest.read_text()):
        raise SystemExit("Original independent review files differ from the pre-fix snapshot")
    (out / "original-sha256.json").write_text(json.dumps(original, indent=2) + "\n")
    overlay = {"Replace": {str(root / "cmd/fingerprint-worker/independent_review_test.go"):
                           str(review / "independent_review_test.go")}}
    (out / "overlay.json").write_text(json.dumps(overlay) + "\n")
    alias = out / "rebuild-clean"
    if not alias.exists():
        alias.symlink_to(artifacts, target_is_directory=True)
    if alias.resolve() != artifacts:
        raise SystemExit("Output rebuild-clean path must refer to the supplied artifact directory")

    def run(name, command, cwd):
        (out / (name + ".command")).write_text(shlex.join(command) + "\n")
        with (out / (name + ".stdout")).open("wb") as stdout, (out / (name + ".stderr")).open("wb") as stderr:
            code = subprocess.run(command, cwd=cwd, stdout=stdout, stderr=stderr).returncode
        (out / (name + ".exit")).write_text(str(code) + "\n")
        if code:
            raise SystemExit(f"{name} failed with exit {code}")

    go = shutil.which("go")
    if not go:
        parser.error("Go must be on PATH")
    run("independent", [go, "test", "-overlay", str(out / "overlay.json"), "-race", "-p", "1",
                        "-count=1", "-timeout", "5m", "-run", "^TestIndependent", "-v", "."], root / "cmd/fingerprint-worker")
    adaptations = []
    for name, variable in [("inventory_audit.py", "out"), ("exact_slices_audit.py", "p")]:
        source = (review / name).read_text()
        tree = ast.parse(source)
        replaced = 0
        for node in tree.body:
            if (isinstance(node, ast.Assign) and len(node.targets) == 1
                    and isinstance(node.targets[0], ast.Name) and node.targets[0].id == variable
                    and isinstance(node.value, ast.Call) and len(node.value.args) == 1):
                node.value.args[0] = ast.Constant(str(out))
                replaced += 1
        if replaced != 1:
            raise SystemExit(f"Expected one audit output-directory assignment in {name}")
        adapted = ast.unparse(tree) + "\n"
        (out / name).write_text(adapted)
        adaptations.append({"script": name, "original_sha256": original[name],
                            "adapted_sha256": hashlib.sha256(adapted.encode()).hexdigest(),
                            "change": f"Only AST assignment {variable} points to the new output directory"})
        run(name.removesuffix(".py"), [shutil.which("python3"), str(out / name)], root)
    if hashes(review) != original:
        raise SystemExit("Independent originals changed during recheck")
    inventory = json.loads((out / "inventory-audit.json").read_text())
    slices = json.loads((out / "exact-slices-audit.json").read_text())
    if inventory["trace_errors"] or inventory["blob_sha_errors"] or slices["errors"]:
        raise SystemExit("Independent source audit found mismatches")
    (out / "recheck.json").write_text(json.dumps({"originals_unchanged": True,
        "independent_go_exit": 0, "adaptations": adaptations,
        "inventory_trace_errors": len(inventory["trace_errors"]),
        "blob_sha_errors": len(inventory["blob_sha_errors"]),
        "exact_slice_errors": len(slices["errors"])}, indent=2) + "\n")
    print("Independent tests and source audits passed; original files unchanged")


if __name__ == "__main__":
    main()
