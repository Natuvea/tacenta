#!/usr/bin/env python3
"""Planted tests for the build-provenance tooling: `build-probe.sh` and
`bind-build-records.py`. No build, no network: the compiler, cargo and rustup
are shims, artifacts are synthetic files, and cargo's JSON output is written by
hand in the shape cargo emits.

Run: python3 tooling/tests/test_build_provenance.py
"""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROBE = ROOT / "tooling" / "build-probe.sh"
BIND = ROOT / "tooling" / "bind-build-records.py"

HASH_A = "a" * 40
HASH_B = "b" * 40
COMMIT = "c" * 40
DALEK_ID = "registry+https://github.com/rust-lang/crates.io-index#curve25519-dalek@4.1.3"
DERIVE_ID = "registry+https://github.com/rust-lang/crates.io-index#curve25519-dalek-derive@0.1.1"
CLI_ID = "path+file:///work/crates/tacenta-cli#1.12.4"
PROFILE = {"opt_level": "3", "debuginfo": 0, "debug_assertions": False, "overflow_checks": False, "test": False}


def run(cmd, env=None, cwd=None):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True, env=env, cwd=cwd, timeout=60)


def artifact_bytes(*hashes):
    body = b"\x7fELF fake artifact\n"
    for h in hashes:
        body += b"panic at /rustc/" + h.encode() + b"/library/core/src/option.rs\n" * 3
    return body


def cargo_json(executable, manifest="/work/crates/tacenta-cli/Cargo.toml", cfgs=None, fresh=False,
               dalek_libs=1, dalek_scripts=1, bins=1, extra_fresh=0, derive=True):
    cfgs = ['curve25519_dalek_bits="64"', 'curve25519_dalek_backend="simd"'] if cfgs is None else cfgs
    msgs = []
    for _ in range(dalek_scripts):
        msgs.append({"reason": "build-script-executed", "package_id": DALEK_ID, "linked_libs": [],
                     "linked_paths": [], "cfgs": cfgs, "env": [], "out_dir": "/t/release/build/curve25519-dalek-1/out"})
    if derive:
        msgs.append({"reason": "compiler-artifact", "package_id": DERIVE_ID, "manifest_path": "/r/Cargo.toml",
                     "target": {"kind": ["proc-macro"], "name": "curve25519_dalek_derive"}, "profile": PROFILE,
                     "features": [], "filenames": [], "executable": None, "fresh": False})
    for _ in range(dalek_libs):
        msgs.append({"reason": "compiler-artifact", "package_id": DALEK_ID, "manifest_path": "/r/Cargo.toml",
                     "target": {"kind": ["lib"], "name": "curve25519_dalek"}, "profile": PROFILE,
                     "features": ["alloc", "default"], "filenames": [], "executable": None, "fresh": fresh})
    for i in range(extra_fresh):
        msgs.append({"reason": "compiler-artifact", "package_id": "registry+x#old-%d@1.0.0" % i,
                     "manifest_path": "/r/Cargo.toml", "target": {"kind": ["lib"], "name": "old%d" % i},
                     "profile": PROFILE, "features": [], "filenames": [], "executable": None, "fresh": True})
    for _ in range(bins):
        msgs.append({"reason": "compiler-artifact", "package_id": CLI_ID, "manifest_path": manifest,
                     "target": {"kind": ["bin"], "name": "tacenta"}, "profile": PROFILE, "features": ["default"],
                     "filenames": [executable], "executable": executable, "fresh": fresh})
    msgs.append({"reason": "build-finished", "success": True})
    return "".join(json.dumps(m) + "\n" for m in msgs)


def record_text(name, data, json_name, json_text, **over):
    fields = {
        "probe_version": "1", "artifact": name,
        "artifact_sha256": hashlib.sha256(data).hexdigest(), "artifact_size": str(len(data)),
        "target": "x86_64-apple-darwin", "probed_at_utc": "2026-12-01T00:00:00Z",
        "rustc_first_line": "rustc 1.98.1 (48a229cea 2026-09-01)", "rustc_release": "1.98.1",
        "rustc_commit_hash": HASH_A, "rustc_commit_date": "2026-09-01", "rustc_host": "aarch64-apple-darwin",
        "rustc_llvm": "22.1.6", "cargo_version": "cargo 1.98.1 (abc 2026-08-01)",
        "active_toolchain": "1.98.1-aarch64-apple-darwin", "env.RUSTFLAGS": "<unset>",
        "env.RUSTUP_TOOLCHAIN": "1.98.1", "cargo_config.none": "none", "git_commit": COMMIT,
        "build.cargo_json": json_name, "build.cargo_json_sha256": hashlib.sha256(json_text.encode()).hexdigest(),
        "build.bin": "tacenta", "build.executable": "/t/x86_64-apple-darwin/release/tacenta",
        "build.executable_sha256": hashlib.sha256(data).hexdigest(), "build.manifest_in_checkout": "true",
        "build.executable_in_target_dir": "true", "build.executable_in_triple_dir": "true",
        "git_tracked_changes": "0",
    }
    for key, value in over.items():
        key = key.replace("__", ".")
        if value is None:
            fields.pop(key, None)
        else:
            fields[key] = value
    if "build.executable_cargo" not in over and "build__executable_cargo" not in over:
        fields["build.executable_cargo"] = fields.get("build.executable", "")
    return "".join("%s=%s\n" % (k, v) for k, v in fields.items())


class Binder(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="provenance-test-"))
        self.arts, self.recs = self.tmp / "dl", self.tmp / "records"
        self.arts.mkdir()
        self.recs.mkdir()
        self.out = self.tmp / "BUILD-RECORDS.json"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def put(self, name="tacenta-darwin-x86_64", data=None, record=True, json_kw=None, **over):
        data = artifact_bytes(HASH_A) if data is None else data
        (self.arts / name).write_bytes(data)
        if record:
            jname = name + ".cargo.jsonl"
            jtext = cargo_json("/t/x86_64-apple-darwin/release/tacenta", **(json_kw or {}))
            (self.recs / jname).write_text(jtext)
            (self.recs / (name + ".probe.txt")).write_text(record_text(name, data, jname, jtext, **over))
        return data

    def bind(self, *extra):
        return run([sys.executable, str(BIND), "--artifacts", str(self.arts), "--records", str(self.recs),
                    "--out", str(self.out)] + list(extra))

    def doc(self):
        return json.loads(self.out.read_text())["artifacts"][0]

    def test_bound_when_everything_agrees(self):
        data = self.put()
        r = self.bind()
        self.assertEqual(r.returncode, 0, r.stderr)
        art = self.doc()
        self.assertEqual(art["sha256"], hashlib.sha256(data).hexdigest())
        self.assertEqual(art["compiler_marker_in_artifact"], HASH_A)
        self.assertEqual(art["invocation"]["dalek"]["backend_cfg"], "simd")
        self.assertFalse(art["invocation"]["dalek"]["nightly_cfg_emitted"])
        self.assertEqual(art["invocation"]["dalek"]["lib_features"], ["alloc", "default"])
        self.assertEqual(art["invocation"]["binary"]["profile"]["opt_level"], "3")
        self.assertEqual(art["invocation"]["units"]["reused_from_earlier_builds"], 0)
        self.assertIn("untracked", art["source"]["boundary"])
        self.assertIn("env.RUSTFLAGS", art["recorded_flag_sources_partial_not_established_by_cargo_json"])

    def test_nightly_cfg_is_reported_and_can_be_forbidden(self):
        self.put(json_kw={"cfgs": ['curve25519_dalek_backend="simd"', "nightly"]})
        self.assertEqual(self.bind().returncode, 0)
        self.assertTrue(self.doc()["invocation"]["dalek"]["nightly_cfg_emitted"])
        r = self.bind("--forbid-dalek-nightly-cfg")
        self.assertEqual(r.returncode, 1)
        self.assertIn("nightly", r.stderr)

    def test_reused_units_are_counted_and_can_be_refused(self):
        self.put(json_kw={"extra_fresh": 2})
        self.assertEqual(self.bind().returncode, 0)
        self.assertEqual(self.doc()["invocation"]["units"]["reused_from_earlier_builds"], 2)
        r = self.bind("--require-no-reuse", "tacenta-darwin-x86_64")
        self.assertEqual(r.returncode, 1)
        self.assertIn("reused", r.stderr)
        self.assertEqual(self.bind("--require-no-reuse", "tacenta-linux-x86_64").returncode, 0)

    def test_executable_of_the_invocation_is_not_the_artifact(self):
        self.put(build__executable_sha256="0" * 64)
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("not this artifact", r.stderr)

    def test_cargo_json_replaced_after_recording(self):
        self.put()
        (self.recs / "tacenta-darwin-x86_64.cargo.jsonl").write_text(cargo_json("/t/x/tacenta", cfgs=["nightly"]))
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("not the one the record names", r.stderr)

    def test_cargo_json_missing(self):
        self.put()
        (self.recs / "tacenta-darwin-x86_64.cargo.jsonl").unlink()
        self.assertEqual(self.bind().returncode, 2)

    def test_two_dalek_libraries_are_ambiguous(self):
        self.put(json_kw={"dalek_libs": 2})
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("ambiguous", r.stderr)

    def test_no_dalek_build_script_event(self):
        self.put(json_kw={"dalek_scripts": 0})
        self.assertEqual(self.bind().returncode, 1)

    def test_a_binary_that_links_no_dalek_is_bound_and_recorded_so(self):
        # The gateway and echo binaries: no dalek unit, script or derive.
        self.put(json_kw={"dalek_libs": 0, "dalek_scripts": 0, "derive": False})
        r = self.bind("--require-stable", "--forbid-dalek-nightly-cfg")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIsNone(self.doc()["invocation"]["dalek"])

    def test_no_dalek_library_but_other_traces_of_it_is_ambiguous(self):
        self.put(json_kw={"dalek_libs": 0, "dalek_scripts": 0})  # the derive macro only
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("ambiguous", r.stderr)

    def test_dalek_build_script_without_its_library_is_ambiguous(self):
        # A build script under the crate's name, but no library unit.
        self.put(json_kw={"dalek_libs": 0, "dalek_scripts": 1, "derive": False})
        jname = "tacenta-darwin-x86_64.cargo.jsonl"
        text = (self.recs / jname).read_text()
        self.assertIn("curve25519-dalek", text)
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("ambiguous", r.stderr)

    def test_an_artifact_naming_dalek_its_build_did_not_link_is_refused(self):
        data = artifact_bytes(HASH_A) + b"panic in curve25519-dalek-4.1.3/src/scalar.rs\n"
        self.put(data=data, json_kw={"dalek_libs": 0, "dalek_scripts": 0, "derive": False})
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("names it", r.stderr)

    def test_bin_missing_or_doubled_in_the_invocation(self):
        self.put(json_kw={"bins": 0})
        self.assertEqual(self.bind().returncode, 1)
        self.put(json_kw={"bins": 2})
        self.assertEqual(self.bind().returncode, 1)

    def test_manifest_outside_the_checkout(self):
        self.put(build__manifest_in_checkout="false")
        self.assertEqual(self.bind().returncode, 1)

    def test_executable_outside_target_dir_or_triple_dir(self):
        self.put(build__executable_in_target_dir="false")
        self.assertEqual(self.bind().returncode, 1)
        self.put(build__executable_in_triple_dir="false")
        self.assertEqual(self.bind().returncode, 1)

    def test_tracked_changes(self):
        self.put(git_tracked_changes="1")
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("tracked change", r.stderr)
        self.assertEqual(self.bind("--allow-dirty-tree").returncode, 0)

    def test_artifacts_from_two_commits(self):
        self.put()
        self.put(name="tacenta-linux-x86_64", git_commit="d" * 40)
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("different commits", r.stderr)

    def test_expect_commit(self):
        self.put()
        self.assertEqual(self.bind("--expect-commit", COMMIT).returncode, 0)
        self.assertEqual(self.bind("--expect-commit", "e" * 40).returncode, 1)

    def test_no_record_is_refused(self):
        self.put(record=False)
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("no build record", r.stderr)

    def test_unknown_key_is_refused_and_its_value_is_not_echoed(self):
        self.put(SECRET_TOKEN="hunter2-should-never-appear")
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("allowlist", r.stderr)
        self.assertNotIn("hunter2", r.stderr)

    def test_environment_name_outside_the_allowlist_is_refused(self):
        self.put(env__HOME="/Users/someone")
        self.assertEqual(self.bind().returncode, 1)

    def test_per_target_and_per_profile_names_are_allowed(self):
        self.put(env__CARGO_TARGET_X86_64_APPLE_DARWIN_RUSTFLAGS="-C target-cpu=x86-64",
                 env__CARGO_PROFILE_RELEASE_LTO="thin")
        self.assertEqual(self.bind().returncode, 0)

    def test_file_changed_after_it_was_recorded(self):
        self.put()
        (self.arts / "tacenta-darwin-x86_64").write_bytes(artifact_bytes(HASH_A) + b"tampered")
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("checksum", r.stderr)

    def test_size_must_match_even_when_the_checksum_does(self):
        self.put(artifact_size="1")
        self.assertEqual(self.bind().returncode, 1)

    def test_compiler_marker_differs_from_the_record(self):
        self.put(data=artifact_bytes(HASH_B))
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("differs", r.stderr)

    def test_no_compiler_marker_leaves_the_question_unresolved(self):
        self.put(data=b"\x7fELF no markers at all\n")
        self.assertEqual(self.bind().returncode, 1)

    def test_two_compiler_markers_are_ambiguous(self):
        self.put(data=artifact_bytes(HASH_A, HASH_B))
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("several compiler markers", r.stderr)

    def test_record_for_another_artifact(self):
        self.put(artifact="tacenta-darwin-arm64")
        self.assertEqual(self.bind().returncode, 1)

    def test_a_record_with_no_artifact(self):
        self.put()
        (self.recs / "tacenta-linux-arm64.probe.txt").write_text("probe_version=1\n")
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("no artifact", r.stderr)

    def test_truncated_line(self):
        self.put()
        path = self.recs / "tacenta-darwin-x86_64.probe.txt"
        path.write_text(path.read_text() + "rustc_rel")
        self.assertEqual(self.bind().returncode, 1)

    def test_duplicate_key(self):
        self.put()
        path = self.recs / "tacenta-darwin-x86_64.probe.txt"
        path.write_text(path.read_text() + "target=x86_64-apple-darwin\n")
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("duplicate", r.stderr)

    def test_require_stable_and_expect_release(self):
        self.put(rustc_release="1.99.0-nightly")
        self.assertEqual(self.bind().returncode, 0)
        self.assertEqual(self.bind("--require-stable").returncode, 1)
        self.put()
        self.assertEqual(self.bind("--expect-release", "tacenta-darwin-x86_64=1.98.1").returncode, 0)
        self.assertEqual(self.bind("--expect-release", "tacenta-darwin-x86_64=1.99.1").returncode, 1)

    def test_image_identity_for_server_artifacts(self):
        self.put(name="tacenta-server")
        self.assertEqual(self.bind("--require-image").returncode, 1)
        image = "sha256:" + "d" * 64
        self.put(name="tacenta-server", image_ref="rust:1-bookworm", image_id="latest", image_resolution="resolved")
        self.assertEqual(self.bind("--require-image").returncode, 1)
        self.put(name="tacenta-server", image_ref="rust:1-bookworm", image_id=image, image_resolution="resolved")
        self.assertEqual(self.bind("--require-image").returncode, 0)
        self.assertEqual(self.bind("--require-image", "--require-image-digest").returncode, 1)
        self.put(name="tacenta-server", image_ref="rust:1-bookworm", image_id=image, image_resolution="resolved",
                 image_digest="rust@sha256:" + "e" * 64)
        self.assertEqual(self.bind("--require-image", "--require-image-digest").returncode, 0)

    def test_an_unexpected_error_is_could_not_inspect_not_a_traceback(self):
        self.put()
        # A well-formed JSON line of an unexpected shape (target is a string).
        jpath = self.recs / "tacenta-darwin-x86_64.cargo.jsonl"
        jtext = '{"reason":"compiler-artifact","package_id":"x","target":"not-an-object"}\n'
        jpath.write_text(jtext)
        path = self.recs / "tacenta-darwin-x86_64.probe.txt"
        lines = [l for l in path.read_text().splitlines() if not l.startswith("build.cargo_json_sha256=")]
        lines.append("build.cargo_json_sha256=" + hashlib.sha256(jtext.encode()).hexdigest())
        path.write_text("\n".join(lines) + "\n")
        r = self.bind()
        self.assertEqual(r.returncode, 2)
        self.assertNotIn("Traceback", r.stderr)

    def test_git_sourced_dalek_is_found_by_target_name(self):
        data = self.put()
        jtext = cargo_json("/t/x86_64-apple-darwin/release/tacenta").replace(
            DALEK_ID, "git+https://github.com/dalek-cryptography/curve25519-dalek?rev=abc#4.1.3")
        (self.recs / "tacenta-darwin-x86_64.cargo.jsonl").write_text(jtext)
        (self.recs / "tacenta-darwin-x86_64.probe.txt").write_text(
            record_text("tacenta-darwin-x86_64", data, "tacenta-darwin-x86_64.cargo.jsonl", jtext))
        r = self.bind()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(self.doc()["invocation"]["dalek"]["backend_cfg"], "simd")

    def test_build_script_env_is_not_reported(self):
        self.put()
        self.assertEqual(self.bind().returncode, 0)
        self.assertNotIn("build_script_env", self.doc()["invocation"]["dalek"])
        self.assertIn("recorded_flag_sources_partial_not_established_by_cargo_json", self.doc())

    def test_host_build_must_match_the_compiler_host(self):
        data = self.put()
        jtext = cargo_json("/w/target/release/tacenta")
        (self.recs / "tacenta-darwin-x86_64.cargo.jsonl").write_text(jtext)
        (self.recs / "tacenta-darwin-x86_64.probe.txt").write_text(record_text(
            "tacenta-darwin-x86_64", data, "tacenta-darwin-x86_64.cargo.jsonl", jtext,
            build__executable="/w/target/release/tacenta", build__executable_in_triple_dir="host-build"))
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("host build", r.stderr)

    def test_explicit_target_equal_to_the_host_binds(self):
        # The macOS arm64 build passes --target aarch64-apple-darwin on an arm64 host.
        data = self.put(target="aarch64-apple-darwin", rustc_host="aarch64-apple-darwin",
                        build__executable="/w/target/aarch64-apple-darwin/release/tacenta")
        jtext = cargo_json("/w/target/aarch64-apple-darwin/release/tacenta")
        (self.recs / "tacenta-darwin-x86_64.cargo.jsonl").write_text(jtext)
        (self.recs / "tacenta-darwin-x86_64.probe.txt").write_text(record_text(
            "tacenta-darwin-x86_64", data, "tacenta-darwin-x86_64.cargo.jsonl", jtext, target="aarch64-apple-darwin",
            rustc_host="aarch64-apple-darwin", build__executable="/w/target/aarch64-apple-darwin/release/tacenta"))
        r = self.bind()
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_host_build_without_target_binds(self):
        data = self.put()
        jtext = cargo_json("/w/target/release/tacenta")
        (self.recs / "tacenta-darwin-x86_64.cargo.jsonl").write_text(jtext)
        (self.recs / "tacenta-darwin-x86_64.probe.txt").write_text(record_text(
            "tacenta-darwin-x86_64", data, "tacenta-darwin-x86_64.cargo.jsonl", jtext, target="x86_64-pc-windows-msvc",
            rustc_host="x86_64-pc-windows-msvc", build__executable="/w/target/release/tacenta",
            build__executable_in_triple_dir="host-build"))
        r = self.bind()
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_cross_build_path_must_name_the_triple(self):
        self.put(target="aarch64-apple-darwin")
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("release directory", r.stderr)

    def test_partly_resolved_image_is_stated_in_the_output(self):
        image = "sha256:" + "d" * 64
        self.put(image_ref="ghcr.io/cross-rs/x:0.2.5", image_id=image,
                 image_resolution="base-only: custom pre-build image not resolved", builder_version="cross 0.2.5")
        self.assertEqual(self.bind().returncode, 0)
        self.assertEqual(self.doc()["image"]["resolution"], "base-only: custom pre-build image not resolved")
        self.assertEqual(self.doc()["builder_version"], "cross 0.2.5")
        r = self.bind("--require-image")
        self.assertEqual(r.returncode, 1)
        self.assertIn("partly resolved", r.stderr)

    def test_image_status_without_an_id_is_refused_not_hidden(self):
        self.put(image_ref="ghcr.io/cross-rs/x:0.2.5", image_resolution="base-only: custom pre-build image not resolved")
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("image id", r.stderr)

    def test_classification_tables_are_disjoint_and_name_real_keys(self):
        # The probe's-word list is the complement of the other two, so the real
        # risks are overlap and stale or misspelled keys in the two tables.
        import importlib.util
        spec = importlib.util.spec_from_file_location("binder", str(BIND))
        binder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(binder)
        cross, partly = set(binder.CROSS_CHECKED), set(binder.PARTLY_CHECKED)
        self.assertEqual(cross & partly, set())
        for key in cross | partly:
            self.assertTrue(binder.key_allowed(key), key)
        baseline = set(k for k in record_text("x", b"", "x.cargo.jsonl", "").splitlines() and
                       (l.split("=", 1)[0] for l in record_text("x", b"", "x.cargo.jsonl", "").splitlines()))
        for key in cross:
            self.assertIn(key, baseline, "a cross-checked key the probe never writes: %s" % key)

    def test_every_record_field_is_classified(self):
        self.put(image_ref="rust:1-bookworm", image_id="sha256:" + "d" * 64, image_resolution="resolved",
                 github__RUNNER_NAME="r1", builder_version="cross 0.2.5")
        self.assertEqual(self.bind().returncode, 0)
        art = self.doc()
        classified = (set(art["fields_cross_checked"]) | set(art["fields_partly_checked"])
                      | set(art["fields_taken_on_the_probes_word"]))
        self.assertEqual(classified, set(art["record"]))
        for k in ("rustc_release", "cargo_version", "rustc_first_line", "github.RUNNER_NAME", "builder_version"):
            self.assertIn(k, art["fields_taken_on_the_probes_word"])
        self.assertIn("rustc_commit_hash", art["fields_cross_checked"])
        self.assertTrue(any("--map-prefix" in n for n in art["trust_notes"]))

    def test_image_without_a_resolution_status_is_refused(self):
        self.put(image_ref="rust:1-bookworm", image_id="sha256:" + "d" * 64)
        self.assertEqual(self.bind().returncode, 1)

    def test_mapped_path_is_recomputed_by_the_binder(self):
        data = self.put()
        jtext = cargo_json("/project/target/x86_64-apple-darwin/release/tacenta")
        (self.recs / "tacenta-darwin-x86_64.cargo.jsonl").write_text(jtext)
        base = dict(build__executable_cargo="/project/target/x86_64-apple-darwin/release/tacenta",
                    build__path_map__1="/project=/home/runner/w")
        (self.recs / "tacenta-darwin-x86_64.probe.txt").write_text(record_text(
            "tacenta-darwin-x86_64", data, "tacenta-darwin-x86_64.cargo.jsonl", jtext,
            build__executable="/home/runner/w/target/x86_64-apple-darwin/release/tacenta", **base))
        self.assertEqual(self.bind().returncode, 0, self.bind().stderr)
        (self.recs / "tacenta-darwin-x86_64.probe.txt").write_text(record_text(
            "tacenta-darwin-x86_64", data, "tacenta-darwin-x86_64.cargo.jsonl", jtext,
            build__executable="/elsewhere/x86_64-apple-darwin/release/tacenta", **base))
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("mappings", r.stderr)

    def test_record_must_hold_cargos_own_path(self):
        self.put(build__executable_cargo="/somewhere/else/tacenta")
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("cargo-reported executable", r.stderr)

    def test_trusted_probe_assertions_are_listed(self):
        self.put()
        self.assertEqual(self.bind().returncode, 0)
        self.assertTrue(any("path_map" in a for a in self.doc()["trust_notes"]))

    def test_record_and_cargo_executable_must_agree(self):
        self.put(build__executable="/t/x86_64-apple-darwin/release/other")
        self.assertEqual(self.bind().returncode, 1)

    def test_cargo_json_name_must_be_the_artifacts(self):
        self.put(build__cargo_json="../elsewhere.jsonl")
        self.assertEqual(self.bind().returncode, 1)

    def test_unsuccessful_or_unfinished_build(self):
        data = self.put()
        jtext = cargo_json("/t/x86_64-apple-darwin/release/tacenta").replace('"success": true', '"success": false')
        (self.recs / "tacenta-darwin-x86_64.cargo.jsonl").write_text(jtext)
        (self.recs / "tacenta-darwin-x86_64.probe.txt").write_text(
            record_text("tacenta-darwin-x86_64", data, "tacenta-darwin-x86_64.cargo.jsonl", jtext))
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("build-finished", r.stderr)

    def test_a_directory_matching_the_glob_is_refused(self):
        self.put()
        (self.arts / "tacenta-extra").mkdir()
        r = self.bind()
        self.assertEqual(r.returncode, 1)
        self.assertIn("not regular files", r.stderr)

    def test_no_artifacts_could_not_inspect(self):
        self.assertEqual(self.bind().returncode, 2)


class Probe(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="probe-test-")).resolve()
        self.home = self.tmp / "home"
        (self.home / ".cargo").mkdir(parents=True)
        self.work = self.tmp / "work"
        self.work.mkdir()
        shim = self.tmp / "shims"
        shim.mkdir()
        (shim / "rustc").write_text(
            "#!/bin/sh\nif [ \"$1\" = -vV ]; then\n"
            "printf 'rustc 1.98.1 (48a229cea 2026-09-01)\\nbinary: rustc\\ncommit-hash: %s\\ncommit-date: 2026-09-01\\nhost: aarch64-apple-darwin\\nrelease: 1.98.1\\nLLVM version: 22.1.6\\n'\nfi\n" % HASH_A)
        (shim / "cargo").write_text("#!/bin/sh\necho 'cargo 1.98.1 (abc 2026-08-01)'\n")
        (shim / "rustup").write_text("#!/bin/sh\necho '1.98.1-aarch64-apple-darwin (overridden by environment variable RUSTUP_TOOLCHAIN)'\n")
        for p in shim.iterdir():
            p.chmod(0o755)
        self.env = {"PATH": "%s:/usr/bin:/bin" % shim, "HOME": str(self.home),
                    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
                    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid"}
        run(["git", "init", "-q"], env=self.env, cwd=self.work)
        (self.work / "crates" / "tacenta-cli").mkdir(parents=True)
        (self.work / "crates" / "tacenta-cli" / "Cargo.toml").write_text("[package]\n")
        (self.work / ".gitignore").write_text("tgt/\nout/\nrecords/\n")
        run(["git", "add", "."], env=self.env, cwd=self.work)
        run(["git", "commit", "-q", "-m", "x"], env=self.env, cwd=self.work)
        self.tdir = self.work / "tgt"
        exe = self.tdir / "x86_64-apple-darwin" / "release" / "tacenta"
        exe.parent.mkdir(parents=True)
        exe.write_bytes(artifact_bytes(HASH_A))
        self.exe = exe
        self.artifact = self.work / "out" / "tacenta-darwin-x86_64"
        self.artifact.parent.mkdir()
        self.artifact.write_bytes(exe.read_bytes())
        self.json = self.tmp / "cargo.jsonl"
        self.json.write_text(cargo_json(str(exe), manifest=str(self.work / "crates" / "tacenta-cli" / "Cargo.toml")))
        self.record = self.work / "records" / "tacenta-darwin-x86_64.probe.txt"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def probe(self, extra_env=None, *extra):
        env = dict(self.env)
        env.update(extra_env or {})
        args = ["bash", str(PROBE), "--artifact", str(self.artifact), "--triple", "x86_64-apple-darwin",
                "--out", str(self.record), "--cargo-json", str(self.json), "--bin", "tacenta"]
        if "--target-dir" not in extra:
            args += ["--target-dir", str(self.tdir)]
        return run(args + list(extra), env=env, cwd=self.work)

    def test_unlisted_variables_stay_out_of_the_record(self):
        r = self.probe({"SECRET_TOKEN": "hunter2-secret", "AWS_SECRET_ACCESS_KEY": "AKIAXXXX",
                        "RUSTFLAGS": "-C target-cpu=x86-64", "RUSTUP_TOOLCHAIN": "1.98.1",
                        "CARGO_PROFILE_RELEASE_LTO": "thin"})
        self.assertEqual(r.returncode, 0, r.stderr)
        text = self.record.read_text()
        self.assertNotIn("hunter2", text)
        self.assertNotIn("AKIAXXXX", text)
        self.assertIn("env.RUSTFLAGS=-C target-cpu=x86-64", text)
        self.assertIn("env.CARGO_PROFILE_RELEASE_LTO=thin", text)
        self.assertIn("rustc_commit_hash=%s" % HASH_A, text)

    def test_probe_then_bind_end_to_end(self):
        r = self.probe()
        self.assertEqual(r.returncode, 0, r.stderr)
        text = self.record.read_text()
        self.assertIn("build.manifest_in_checkout=true", text)
        self.assertIn("build.executable_in_target_dir=true", text)
        self.assertIn("build.executable_in_triple_dir=true", text)
        self.assertIn("git_tracked_changes=0", text)
        out = self.tmp / "BUILD-RECORDS.json"
        r = run([sys.executable, str(BIND), "--artifacts", str(self.work / "out"), "--records",
                 str(self.work / "records"), "--out", str(out)])
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_executable_reported_by_cargo_must_exist(self):
        self.exe.unlink()
        self.assertEqual(self.probe().returncode, 2)

    def test_executable_outside_the_target_dir_is_recorded_as_such(self):
        other = self.tmp / "elsewhere"
        other.mkdir()
        self.assertEqual(self.probe({}, "--target-dir", str(other)).returncode, 0)
        self.assertIn("build.executable_in_target_dir=false", self.record.read_text())

    def test_build_from_another_checkout_is_recorded_as_such(self):
        elsewhere = self.tmp / "other-checkout" / "crates" / "tacenta-cli"
        elsewhere.mkdir(parents=True)
        self.json.write_text(cargo_json(str(self.exe), manifest=str(elsewhere / "Cargo.toml")))
        self.assertEqual(self.probe().returncode, 0)
        self.assertIn("build.manifest_in_checkout=false", self.record.read_text())

    def test_tracked_change_is_counted(self):
        (self.work / "crates" / "tacenta-cli" / "Cargo.toml").write_text("[package]\nchanged\n")
        self.assertEqual(self.probe().returncode, 0)
        self.assertIn("git_tracked_changes=1", self.record.read_text())

    def test_map_prefix_for_container_paths(self):
        self.json.write_text(cargo_json("/project/tgt/x86_64-apple-darwin/release/tacenta",
                                        manifest="/project/crates/tacenta-cli/Cargo.toml"))
        self.assertEqual(self.probe({}, "--map-prefix", "/project=%s" % self.work).returncode, 0)
        self.assertIn("build.manifest_in_checkout=true", self.record.read_text())

    def test_cargo_config_only_allowlisted_lines(self):
        (self.work / ".cargo").mkdir()
        (self.work / ".cargo" / "config.toml").write_text(
            '[registry]\ntoken = "super-secret-token"\n[build]\nrustflags = ["-C", "target-cpu=native"]\n')
        self.assertEqual(self.probe().returncode, 0)
        text = self.record.read_text()
        self.assertIn("keys:rustflags", text)
        self.assertNotIn("super-secret-token", text)

    def test_reduced_json_drops_env_and_home(self):
        text = cargo_json(str(self.exe), manifest=str(self.work / "crates" / "tacenta-cli" / "Cargo.toml"))
        text = text.replace('"env": []', '"env": [["SECRETISH", "%s"]]' % self.home)
        self.json.write_text(text)
        self.assertEqual(self.probe().returncode, 0)
        kept = (self.work / "records" / "tacenta-darwin-x86_64.cargo.jsonl").read_text()
        self.assertNotIn("SECRETISH", kept)
        self.assertNotIn('"env"', kept)
        self.assertIn("build.cargo_json_original_sha256=", self.record.read_text())

    def test_config_files_in_parent_directories_are_found_by_checksum_and_key_names(self):
        (self.tmp / ".cargo").mkdir()
        (self.tmp / ".cargo" / "config.toml").write_text('[build]\nrustflags = [\n  "-C", "target-cpu=native",\n]\n[registry]\ntoken = "super-secret-token"\n')
        self.assertEqual(self.probe().returncode, 0)
        text = self.record.read_text()
        self.assertIn("keys:rustflags", text)
        self.assertNotIn("super-secret-token", text)
        self.assertNotIn("target-cpu=native", text)

    def test_outside_a_git_checkout_the_probe_refuses(self):
        shutil.rmtree(self.work / ".git")
        self.assertEqual(self.probe().returncode, 2)

    def test_inside_a_bare_repository_the_probe_refuses(self):
        # rev-parse HEAD succeeds in a bare repository; --show-toplevel does not.
        bare = self.tmp / "bare.git"
        run(["git", "clone", "-q", "--bare", str(self.work), str(bare)], env=self.env)
        env = dict(self.env)
        r = run(["bash", str(PROBE), "--artifact", str(self.artifact), "--triple", "x86_64-apple-darwin",
                 "--out", str(self.tmp / "rec.probe.txt"), "--cargo-json", str(self.json), "--bin", "tacenta",
                 "--target-dir", str(self.tdir)], env=env, cwd=bare)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn("not in a git checkout", r.stderr)

    def test_missing_target_dir_is_refused(self):
        self.assertEqual(self.probe({}, "--target-dir", str(self.tmp / "nowhere")).returncode, 2)

    def test_home_of_slash_does_not_rewrite_paths(self):
        r = self.probe({"HOME": "/"})
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("build.executable=/", self.record.read_text())

    def test_missing_cargo_json(self):
        self.json.unlink()
        self.assertEqual(self.probe().returncode, 2)

    def test_missing_artifact(self):
        self.artifact.unlink()
        self.assertEqual(self.probe().returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=1)
