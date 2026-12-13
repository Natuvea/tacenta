#!/usr/bin/env python3
"""Planted failures for tooling/check-lock-only-exceptions.py.

A check that has only ever passed has shown nothing. Each case below plants one
way the premise (or the inspection of it) can go wrong and requires the exit
status and the message the check is meant to give:

  exit 0  the premise holds
  exit 1  the premise is violated (a prohibited crate is reachable, an exception
          is stale, or audit.toml holds an exception the script does not list)
  exit 2  FAILED CLOSED: the graph could not be inspected

The first group runs the real script against a fake `cargo` (the `CARGO`
environment variable the script honours) and fixture files, so every failure of
`cargo tree` itself can be planted. The second group runs it, with the real
cargo, against a copy of this workspace into which a prohibited crate is
planted for real: through a feature flag, for another platform, as a build
dependency and as a dev dependency, and by breaking a manifest. The third
group plants the RUSTSEC-2026-0620 premise failures, including each way the
release-workflow list (tooling/release-workflows.txt) can be wrong. Nothing is
skipped: a case that cannot run fails.

Run: python3 tooling/tests/test_check_lock_only_exceptions.py
Python 3.9 compatible; standard library only.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
SCRIPT = os.path.join(REPO, "tooling", "check-lock-only-exceptions.py")

SHIM = """#!/usr/bin/env python3
import json, os, sys
cfg = json.load(open(os.environ["FAKE_CARGO_CFG"]))
args = sys.argv[1:]
if "--all-features" in args:
    scope = "all-features"
elif "--no-default-features" in args:
    scope = "no-default-features"
else:
    scope = "default-features"
entry = cfg.get(scope, cfg.get("*"))
sys.stdout.write(entry.get("stdout", ""))
sys.stderr.write(entry.get("stderr", ""))
sys.exit(entry.get("exit", 0))
"""

AUDIT_TOML = """[advisories]
ignore = [
    # a comment that names RUSTSEC-2099-9999 must not count as an exception
    "RUSTSEC-2023-0071",
    "RUSTSEC-2026-0173",
    "RUSTSEC-2025-0134",
    "RUSTSEC-2026-0459",
    "RUSTSEC-2026-0538",
]
"""

LOCK = """# fixture
version = 4

[[package]]
name = "libsqlite3-sys"
version = "0.30.1"

[[package]]
name = "quinn-udp"
version = "0.5.15"

[[package]]
name = "tokio"
version = "1.53.1"
"""


def tree(extra=(), drop=(), filler=260, tail=""):
    lines = []
    for member in ("tacenta-accounts", "tacenta-client", "tacenta-server"):
        lines.append("%s v1.12.4 (/fx/crates/%s)" % (member, member))
    lines.append("")
    for control in ("sqlx", "tokio", "reqwest"):
        if control not in drop:
            lines.append("%s v1.0.0" % control)
    for index in range(filler):
        lines.append("filler-%03d v0.1.0" % index)
    lines.extend(extra)
    return "\n".join(lines) + "\n" + tail


class Fixture(object):
    """A directory laid out like the repository, with a fake cargo."""

    def __init__(self, audit=AUDIT_TOML, lock=LOCK, config=None, shim=True):
        self.dir = tempfile.mkdtemp(prefix="lockonly-")
        os.makedirs(os.path.join(self.dir, "tooling"))
        os.makedirs(os.path.join(self.dir, ".cargo"))
        shutil.copy(SCRIPT, os.path.join(self.dir, "tooling", "check-lock-only-exceptions.py"))
        if audit is not None:
            with open(os.path.join(self.dir, ".cargo", "audit.toml"), "w") as handle:
                handle.write(audit)
        if lock is not None:
            with open(os.path.join(self.dir, "Cargo.lock"), "w") as handle:
                handle.write(lock)
        with open(os.path.join(self.dir, "Cargo.toml"), "w") as handle:
            handle.write("[workspace]\n")
        self.shim = os.path.join(self.dir, "fake-cargo")
        with open(self.shim, "w") as handle:
            handle.write(SHIM)
        os.chmod(self.shim, 0o755)
        self.cfg = os.path.join(self.dir, "cfg.json")
        with open(self.cfg, "w") as handle:
            json.dump(config if config is not None else {"*": {"stdout": tree()}}, handle)

    def run(self, cargo=None):
        env = dict(os.environ)
        env["CARGO"] = cargo if cargo is not None else self.shim
        env["FAKE_CARGO_CFG"] = self.cfg
        done = subprocess.run([sys.executable, os.path.join(self.dir, "tooling", "check-lock-only-exceptions.py")],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, env=env)
        return done.returncode, done.stdout + done.stderr

    def close(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class FakeCargo(unittest.TestCase):
    def check(self, expect, text, **kwargs):
        fixture = Fixture(**kwargs.pop("fixture", {}))
        self.addCleanup(fixture.close)
        if "config" in kwargs:
            with open(fixture.cfg, "w") as handle:
                json.dump(kwargs["config"], handle)
        status, output = fixture.run(cargo=kwargs.get("cargo"))
        self.assertEqual(status, expect, output)
        for needle in (text if isinstance(text, (list, tuple)) else [text]):
            self.assertIn(needle, output)

    # --- the premise holds ---------------------------------------------------
    def test_premise_holds(self):
        self.check(0, ["premise holds", "scope all-features", "not fixed: the package remains in Cargo.lock"])

    def test_records_scopes_and_the_disposition(self):
        self.check(0, ["cargo tree --workspace --target all -e normal,build,dev --locked",
                       "all-features, default-features, no-default-features",
                       "RUSTSEC-2026-0459 libsqlite3-sys: absent from all 3 scopes"])

    # --- a prohibited crate appears (exit 1) --------------------------------
    def test_sqlite_in_all_features(self):
        self.check(1, ["RUSTSEC-2026-0459", "libsqlite3-sys", "all-features"],
                   config={"*": {"stdout": tree()}, "all-features": {"stdout": tree(extra=["libsqlite3-sys v0.30.1"])}})

    def test_quinn_udp_in_default_features(self):
        self.check(1, ["RUSTSEC-2026-0538", "quinn-udp", "default-features"],
                   config={"*": {"stdout": tree()}, "default-features": {"stdout": tree(extra=["quinn-udp v0.5.15"])}})

    def test_present_in_only_the_smallest_scope(self):
        self.check(1, ["no-default-features"],
                   config={"*": {"stdout": tree()}, "no-default-features": {"stdout": tree(extra=["libsqlite3-sys v0.30.1"])}})

    def test_a_patched_version_in_the_graph_still_fails(self):
        self.check(1, ["libsqlite3-sys 0.40.0"],
                   config={"*": {"stdout": tree(extra=["libsqlite3-sys v0.40.0"])}})

    # --- the graph cannot be inspected (exit 2) ------------------------------
    def test_cargo_fails(self):
        self.check(2, ["FAILED CLOSED", "exited 101"],
                   config={"*": {"stdout": "", "stderr": "error: could not parse manifest\n", "exit": 101}})

    def test_cargo_prints_nothing(self):
        self.check(2, ["FAILED CLOSED", "printed nothing"], config={"*": {"stdout": ""}})

    def test_listing_cut_short_below_the_floor(self):
        self.check(2, ["FAILED CLOSED", "below the floor"], config={"*": {"stdout": tree(filler=20)}})

    def test_listing_cut_in_the_middle_of_a_line(self):
        self.check(2, ["FAILED CLOSED", "does not recognise"], config={"*": {"stdout": tree(tail="reqw")}})

    def test_garbage_with_exit_zero(self):
        self.check(2, ["FAILED CLOSED", "does not recognise"],
                   config={"*": {"stdout": "error: something went wrong\n" + tree()}})

    def test_control_crate_missing(self):
        self.check(2, ["FAILED CLOSED", "control crates missing", "sqlx"],
                   config={"*": {"stdout": tree()}, "all-features": {"stdout": tree(drop=("sqlx",))}})

    def test_workspace_member_missing(self):
        text = tree().replace("tacenta-server v1.12.4 (/fx/crates/tacenta-server)", "tacenta-server v1.12.4")
        self.check(2, ["FAILED CLOSED", "workspace members not listed"], config={"*": {"stdout": text}})

    def test_cargo_binary_missing(self):
        self.check(2, ["FAILED CLOSED", "cannot run"], cargo="/nonexistent/cargo")

    # --- the exception list itself -------------------------------------------
    def test_unlisted_exception_in_audit_toml(self):
        self.check(1, ["RUSTSEC-2099-0001", "does not list"],
                   fixture={"audit": AUDIT_TOML.replace('"RUSTSEC-2026-0538",', '"RUSTSEC-2026-0538",\n    "RUSTSEC-2099-0001",')})

    def test_audit_toml_missing(self):
        self.check(2, ["FAILED CLOSED", "cannot read"], fixture={"audit": None})

    def test_audit_toml_with_a_non_advisory_entry(self):
        self.check(2, ["FAILED CLOSED", "is not an advisory id"],
                   fixture={"audit": AUDIT_TOML.replace('"RUSTSEC-2026-0538",', '"RUSTSEC-2026-0538",\n    "everything",')})

    def test_a_comment_naming_an_advisory_is_not_an_exception(self):
        self.check(0, "premise holds")  # the fixture's comment names RUSTSEC-2099-9999

    def test_stale_exception_no_affected_version_in_the_lock(self):
        self.check(1, ["stale", "RUSTSEC-2026-0459"],
                   fixture={"lock": LOCK.replace('name = "libsqlite3-sys"\nversion = "0.30.1"',
                                                 'name = "libsqlite3-sys"\nversion = "0.40.0"')})

    def test_stale_exception_package_gone_from_the_lock(self):
        self.check(1, ["stale", "RUSTSEC-2026-0538"],
                   fixture={"lock": LOCK.replace('name = "quinn-udp"', 'name = "something-else"')})

    def test_unexpected_error_fails_closed(self):
        # A version string the script cannot parse raises an error nobody planned for.
        self.check(2, ["FAILED CLOSED", "unexpected ValueError"],
                   fixture={"lock": LOCK.replace('version = "0.30.1"', 'version = "not-a-version"')})

    def test_lockfile_missing(self):
        self.check(2, ["FAILED CLOSED", "cannot read"], fixture={"lock": None})

    def test_unconfigured_exception_is_not_enforced(self):
        # Without the ignore, the raw `cargo audit` reports the finding; this
        # check protects exceptions and says so by not claiming more.
        no_sqlite = AUDIT_TOML.replace('    "RUSTSEC-2026-0459",\n', "")
        self.check(0, "premise holds", fixture={"audit": no_sqlite},
                   config={"*": {"stdout": tree(extra=["libsqlite3-sys v0.30.1"])}})


def copy_workspace():
    """Copy the tracked files of this repository into a temporary directory."""
    target = tempfile.mkdtemp(prefix="lockonly-live-")
    listing = subprocess.run(["git", "-C", REPO, "ls-files", "-z"], stdout=subprocess.PIPE, check=True).stdout
    for name in listing.decode().split("\0"):
        if not name:
            continue
        source = os.path.join(REPO, name)
        if not os.path.isfile(source):
            continue
        destination = os.path.join(target, name)
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        shutil.copy2(source, destination)
    return target


class RealCargo(unittest.TestCase):
    """Real cargo, a real copy of the workspace, a real planted dependency."""

    def planted(self, edit, refresh=True):
        root = copy_workspace()
        self.addCleanup(shutil.rmtree, root, True)
        edit(root)
        if refresh:  # the plant changes Cargo.lock, which the check requires --locked
            done = subprocess.run(["cargo", "metadata", "--format-version", "1", "--manifest-path",
                                   os.path.join(root, "Cargo.toml")],
                                  stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, universal_newlines=True)
            self.assertEqual(done.returncode, 0, "cannot refresh the planted lockfile: " + done.stderr[-300:])
        done = subprocess.run([sys.executable, os.path.join(root, "tooling", "check-lock-only-exceptions.py")],
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        return done.returncode, done.stdout + done.stderr

    @staticmethod
    def append(path, text):
        def edit(root):
            with open(os.path.join(root, path), "a") as handle:
                handle.write(text)
        return edit

    def test_unmodified_workspace_passes(self):
        status, output = self.planted(lambda root: None, refresh=False)
        self.assertEqual(status, 0, output)

    def test_sqlite_feature_planted_on_sqlx(self):
        def edit(root):
            path = os.path.join(root, "crates", "tacenta-accounts", "Cargo.toml")
            text = open(path).read()
            self.assertIn('"postgres",', text)
            open(path, "w").write(text.replace('"postgres",', '"postgres",\n    "sqlite",', 1))
        status, output = self.planted(edit)
        self.assertEqual(status, 1, output)
        self.assertIn("libsqlite3-sys", output)

    def test_quinn_udp_planted_as_a_dependency(self):
        status, output = self.planted(self.append(
            "crates/tacenta-cli/Cargo.toml", '\n[dependencies.quinn-udp]\nversion = "0.5"\n'))
        self.assertEqual(status, 1, output)
        self.assertIn("quinn-udp", output)
        self.assertIn("RUSTSEC-2026-0538", output)

    def test_planted_for_another_platform_only(self):
        status, output = self.planted(self.append(
            "crates/tacenta-accounts/Cargo.toml", "\n[target.'cfg(windows)'.dependencies]\nlibsqlite3-sys = \"0.30.1\"\n"))
        self.assertEqual(status, 1, output)
        self.assertIn("libsqlite3-sys", output)

    def test_planted_as_a_build_dependency(self):
        status, output = self.planted(self.append(
            "crates/tacenta-accounts/Cargo.toml", "\n[build-dependencies]\nlibsqlite3-sys = \"0.30.1\"\n"))
        self.assertEqual(status, 1, output)

    def test_planted_as_a_dev_dependency(self):
        def edit(root):
            path = os.path.join(root, "crates", "tacenta-accounts", "Cargo.toml")
            text = open(path).read()
            self.assertIn("[dev-dependencies]", text)
            open(path, "w").write(text.replace("[dev-dependencies]", '[dev-dependencies]\nlibsqlite3-sys = "0.30.1"', 1))
        status, output = self.planted(edit)
        self.assertEqual(status, 1, output)

    def test_default_members_do_not_hide_a_member(self):
        def edit(root):
            path = os.path.join(root, "Cargo.toml")
            text = open(path).read()
            self.assertIn("members = [", text)
            self.assertNotIn("default-members", text)
            open(path, "w").write(text.replace("members = [", 'default-members = ["crates/tacenta-core"]\nmembers = [', 1))
            with open(os.path.join(root, "crates", "tacenta-accounts", "Cargo.toml"), "a") as handle:
                handle.write("\n[build-dependencies]\nlibsqlite3-sys = \"0.30.1\"\n")
        status, output = self.planted(edit)
        self.assertEqual(status, 1, output)
        self.assertIn("libsqlite3-sys", output)

    def test_broken_manifest_fails_closed(self):
        status, output = self.planted(self.append("crates/tacenta-accounts/Cargo.toml", "\n[[[ not toml\n"), refresh=False)
        self.assertEqual(status, 2, output)
        self.assertIn("FAILED CLOSED", output)

    def test_lockfile_out_of_date_fails_closed(self):
        status, output = self.planted(self.append(
            "crates/tacenta-accounts/Cargo.toml", "\n[dev-dependencies.fixture-only]\npackage = \"itoa\"\nversion = \"1\"\n"),
            refresh=False)
        self.assertEqual(status, 2, output)
        self.assertIn("FAILED CLOSED", output)


DALEK_AUDIT = AUDIT_TOML.replace('"RUSTSEC-2026-0538",', '"RUSTSEC-2026-0538",\n    "RUSTSEC-2026-0620",')
DALEK_LOCK = LOCK + """
[[package]]
name = "curve25519-dalek"
version = "4.1.3"
"""
BIND_CALL = """      - run: |
          python3 tooling/bind-build-records.py --artifacts out --records records \\
            --expect-commit "$GITHUB_SHA" \\
            --require-stable --forbid-dalek-nightly-cfg
"""


# Workflow paths are built with os.path.join, not written out: they name
# fixture files, not workflows of this repository (the public snapshot's
# reference audit reads a literal workflow path as a reference).
def workflow(name):
    return os.path.join(".github", "workflows", name)


PRIVATE_LIST = "# release workflows\n%s\n%s\n" % (workflow("publish-cli.yml"), workflow("deploy-server.yml"))
PUBLIC_LIST = """# None. This repository builds no release artifacts.
"""
# A workflow like the public snapshot's ci.yml: tests and checks, no artifact.
PUBLIC_CI = """# a comment naming cargo build --release, actions/upload-artifact and gh release is not a call
jobs:
  checks:
    steps:
      - run: cargo test --locked --workspace
      - run: cargo install cargo-audit --version =0.22.2 --locked
      - run: bash tooling/check-advisories.sh
"""


class StableOnly(unittest.TestCase):
    """RUSTSEC-2026-0620: the premise is how release artifacts are compiled."""

    def run_with(self, lock=DALEK_LOCK, cli=BIND_CALL, server=BIND_CALL, extra=None, listing=PRIVATE_LIST):
        fixture = Fixture(audit=DALEK_AUDIT, lock=lock)
        self.addCleanup(fixture.close)
        if listing is not None:
            with open(os.path.join(fixture.dir, "tooling", "release-workflows.txt"), "w") as handle:
                handle.write(listing)
        workflows = os.path.join(fixture.dir, ".github", "workflows")
        os.makedirs(workflows)
        for name, text in (("publish-cli.yml", cli), ("deploy-server.yml", server)):
            if text is not None:
                with open(os.path.join(workflows, name), "w") as handle:
                    handle.write(text)
        for rel, text in (extra or {}).items():
            path = os.path.join(fixture.dir, rel)
            if not os.path.isdir(os.path.dirname(path)):
                os.makedirs(os.path.dirname(path))
            with open(path, "w") as handle:
                handle.write(text)
        return fixture.run()

    def expect(self, result, status, needles):
        code, output = result
        self.assertEqual(code, status, output)
        for needle in needles:
            self.assertIn(needle, output)

    def test_premise_holds(self):
        self.expect(self.run_with(), 0, ["RUSTSEC-2026-0620 curve25519-dalek 4.1.3",
                                         "deploy-server.yml: 1 binder call(s)", "premise holds"])

    def test_server_binder_without_require_stable(self):
        self.expect(self.run_with(server=BIND_CALL.replace("--require-stable ", "")), 1,
                    ["deploy-server.yml lacks --require-stable"])

    def test_cli_binder_without_the_dalek_cfg_refusal(self):
        self.expect(self.run_with(cli=BIND_CALL.replace(" --forbid-dalek-nightly-cfg", "")), 1,
                    ["publish-cli.yml lacks --forbid-dalek-nightly-cfg"])

    def test_a_flag_only_in_a_comment_does_not_count(self):
        cli = "# --require-stable --forbid-dalek-nightly-cfg\n" + BIND_CALL.replace(" --forbid-dalek-nightly-cfg", "")
        self.expect(self.run_with(cli=cli), 1, ["lacks --forbid-dalek-nightly-cfg"])

    def test_a_workflow_with_no_binder_call(self):
        self.expect(self.run_with(server="jobs: {}\n"), 1, ["deploy-server.yml has no bind-build-records.py call"])

    def test_a_missing_release_workflow_fails_closed(self):
        self.expect(self.run_with(server=None), 2, ["FAILED CLOSED", "deploy-server.yml is missing"])

    def test_a_dalek_version_outside_the_premise(self):
        self.expect(self.run_with(lock=DALEK_LOCK.replace("4.1.3", "5.0.0")), 1,
                    ["outside the 4.0.0-4.1.3 line", "Re-assess"])

    def test_a_patched_dalek_makes_the_exception_stale(self):
        self.expect(self.run_with(lock=DALEK_LOCK.replace("4.1.3", "5.1.0")), 1, ["exception is stale"])

    def test_a_nightly_toolchain_file(self):
        self.expect(self.run_with(extra={"rust-toolchain.toml": '[toolchain]\nchannel = "nightly"\n'}), 1,
                    ["rust-toolchain.toml names a nightly toolchain"])

    def test_a_forced_backend(self):
        self.expect(self.run_with(extra={".cargo/config.toml": '[build]\nrustflags = ["--cfg", '
                                         '"curve25519_dalek_backend=\\"simd\\""]\n'}), 1,
                    ["a dalek backend is forced in .cargo/config.toml"])

    # --- the release-workflow list (tooling/release-workflows.txt) ----------
    def test_private_style_list_clean(self):
        self.expect(self.run_with(extra={workflow("ci.yml"): PUBLIC_CI}), 0,
                    ["release-workflows.txt lists 2 release workflow(s)", "every one with a binder call is listed",
                     "premise holds"])

    def test_list_file_missing_fails_closed(self):
        self.expect(self.run_with(listing=None), 2, ["FAILED CLOSED", "release-workflows.txt is missing"])

    def test_listed_workflow_missing_fails_closed(self):
        self.expect(self.run_with(cli=None), 2, ["FAILED CLOSED", "publish-cli.yml is missing (listed in"])

    def test_listed_workflow_without_flags(self):
        self.expect(self.run_with(cli=BIND_CALL.replace("--require-stable ", "")), 1,
                    ["publish-cli.yml lacks --require-stable"])

    def test_unlisted_workflow_with_a_binder_call(self):
        self.expect(self.run_with(extra={workflow("nightly-build.yml"): BIND_CALL}), 1,
                    ["nightly-build.yml", "does not list it", "unlisted release workflow"])

    def test_unlisted_workflow_with_a_flagless_binder_call(self):
        call = BIND_CALL.replace(" --forbid-dalek-nightly-cfg", "").replace("--require-stable", "")
        self.expect(self.run_with(extra={workflow("other.yml"): call}), 1,
                    ["other.yml", "unlisted release workflow"])

    def test_empty_list_clean(self):
        self.expect(self.run_with(cli=None, server=None, listing=PUBLIC_LIST,
                                  extra={workflow("ci.yml"): PUBLIC_CI}), 0,
                    ["lists no release workflows (this repository builds no release artifacts)",
                     "none builds or publishes one", "premise holds"])

    def test_empty_list_with_cargo_build_release(self):
        ci = PUBLIC_CI + "      - run: |\n          cargo build --locked \\\n            --release -p tacenta-cli\n"
        self.expect(self.run_with(cli=None, server=None, listing=PUBLIC_LIST,
                                  extra={workflow("ci.yml"): ci}), 1,
                    ["lists no release workflows", "ci.yml builds or publishes one",
                     "a release cargo build or install"])

    def test_empty_list_with_cargo_build_short_r(self):
        ci = PUBLIC_CI + "      - run: cargo build -r -p tacenta-cli\n"
        self.expect(self.run_with(cli=None, server=None, listing=PUBLIC_LIST,
                                  extra={workflow("ci.yml"): ci}), 1,
                    ["a release cargo build or install"])

    def test_empty_list_with_upload_artifact(self):
        ci = PUBLIC_CI + "      - uses: actions/upload-artifact@0000000000000000000000000000000000000000\n"
        self.expect(self.run_with(cli=None, server=None, listing=PUBLIC_LIST,
                                  extra={workflow("ci.yml"): ci}), 1,
                    ["ci.yml builds or publishes one", "actions/upload-artifact"])

    def test_empty_list_with_gh_release(self):
        ci = PUBLIC_CI + "      - run: gh release upload v1 out/*\n"
        self.expect(self.run_with(cli=None, server=None, listing=PUBLIC_LIST,
                                  extra={workflow("ci.yml"): ci}), 1, ["gh release"])

    def test_empty_list_with_a_binder_call(self):
        self.expect(self.run_with(cli=None, listing=PUBLIC_LIST,
                                  extra={workflow("ci.yml"): PUBLIC_CI}), 1,
                    ["deploy-server.yml builds or publishes one", "a bind-build-records call"])

    def test_empty_list_and_no_workflows_fails_closed(self):
        self.expect(self.run_with(cli=None, server=None, listing=PUBLIC_LIST), 2,
                    ["FAILED CLOSED", "holds no workflow file"])

    def test_list_entry_outside_the_workflow_directory_fails_closed(self):
        self.expect(self.run_with(listing=PRIVATE_LIST + "tooling/elsewhere.yml\n"), 2,
                    ["FAILED CLOSED", "is not a workflow file directly under"])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    print("cases run: %d, failures: %d, errors: %d, skipped: %d"
          % (result.testsRun, len(result.failures), len(result.errors), len(result.skipped)))
    sys.exit(0 if result.wasSuccessful() and not result.skipped else 1)
