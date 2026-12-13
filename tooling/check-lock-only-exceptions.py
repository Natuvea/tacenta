#!/usr/bin/env python3
"""Fail-closed check for advisory exceptions that rest on "in Cargo.lock, in no build graph".

`cargo audit` reads Cargo.lock, which lists every crate that *could* be chosen,
not the crates a build compiles. For two advisories the vulnerable crate is in
the lockfile and in no build graph, and `.cargo/audit.toml` ignores them:

  RUSTSEC-2026-0459  libsqlite3-sys   (bundled SQLite; reached only through sqlx-sqlite)
  RUSTSEC-2026-0538  quinn-udp        (reached only through quinn, an optional reqwest feature)

An exception does not fix a vulnerable package. Cargo.lock still holds both
crates after this check passes. What this script establishes is narrower and
is re-established on every run: neither crate is in the resolved dependency
graph of any workspace member in the scopes below, and every exception in
`.cargo/audit.toml` is one this script knows about.

Scopes (recorded, and printed on every run), each one `cargo tree`:
  workspace      `--workspace`: every member of the workspace at the repository root
  features       `--all-features`, default features, and `--no-default-features`.
                 All-features is a superset of every feature set a shipped build
                 uses, so absence there implies absence in each of them; the
                 other two are kept so that the record states them.
  targets        `--target all`: target-specific dependencies (for example
                 `cfg(windows)`) are in the graph
  dependency     `-e normal,build,dev`
  kinds
  lockfile       `--locked`: the graph is the one Cargo.lock describes
  excluded       the `oracle/` workspace is excluded from the product workspace
                 (root Cargo.toml) and is not shipped; it is outside these scopes

Why `cargo tree` and not `cargo metadata`. `cargo metadata`'s resolve graph lists
optional dependency edges that no build selects: on 2026-12-01 it reported both
crates below as reachable (tacenta-accounts -> sqlx -> sqlx-sqlite ->
libsqlite3-sys; tacenta-cli -> reqwest -> quinn -> quinn-udp), while the
compiler's own unit graph (`cargo build --unit-graph`, host plus four other
targets, all features, all targets) contained neither. `cargo tree` applies
feature resolution: on the same tree it agreed with the unit graph on the host
and, with `--target all`, contained every package of each cross-target unit
graph. A premise check built on `cargo metadata` would reject the true state;
one built on the lockfile would be the problem this script exists to avoid.

RUSTSEC-2026-0620 (curve25519-dalek) rests on how release artifacts are
compiled, not on the graph: see STABLE_ONLY below. Which workflows build
release artifacts is read from `tooling/release-workflows.txt`, one path per
line. The private tree lists publish-cli.yml and deploy-server.yml; the public
snapshot's overlay lists none, because that repository builds no release
artifacts. The list is checked in both directions: the file missing or
unreadable fails closed (an absent list is not an empty one); each listed
workflow must exist and every binder call in it must carry the flags; a
workflow under `.github/workflows/` with a binder call that the list does not
name is a violation; and when the list is empty, a workflow that builds or
publishes a release artifact (a binder call, a `cargo build`/`cargo install`
with `--release`, `-r` or `--profile release`, `actions/upload-artifact`, or
`gh release`) is a violation. The record line says which case applied.

Fail-closed. Exit 0 means the premise holds. Exit 1 means the premise is
violated (a prohibited crate is reachable, an exception is stale, or
`.cargo/audit.toml` holds an exception this script does not list). Exit 2 means
the graph could not be inspected or did not look like a graph: cargo failed, its
output was empty, truncated, not JSON or lacked the resolve graph, the controls
below were missing, a file could not be read, or the release-workflow list (or
a workflow it names) is missing. Nothing here passes by
looking at nothing.

Controls and floors. A graph that resolves nothing, or that was cut short, would
also "not contain" the crates. Each scope therefore has to contain crates that
must be there, which proves feature resolution ran, and at least FLOORS distinct
packages, set well below today's counts, which catches a truncated listing. If a
control disappears for a good reason, or the floors become wrong, update them in
the same change.

Python 3.9 compatible; standard library only.
"""
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUDIT_TOML = os.path.join(ROOT, ".cargo", "audit.toml")
LOCKFILE = os.path.join(ROOT, "Cargo.lock")
MANIFEST = os.path.join(ROOT, "Cargo.toml")


def _v(text):
    return tuple(int(x) for x in text.split("-")[0].split("+")[0].split(".")[:3])


# Exceptions this script enforces: advisory id -> the vulnerable package and the
# versions the advisory affects. "Affected" is used only to decide that an
# exception is stale (no affected version left in the lockfile).
LOCK_ONLY = {
    "RUSTSEC-2026-0459": {
        "package": "libsqlite3-sys",
        # Advisory: patched >= 0.39.0, unaffected < 0.6.0.
        "affected": lambda v: (0, 6, 0) <= v < (0, 39, 0),
    },
    "RUSTSEC-2026-0538": {
        "package": "quinn-udp",
        # Advisory: patched >= 0.5.16, < 0.6.0 or >= 0.6.3.
        "affected": lambda v: v < (0, 5, 16) or (0, 6, 0) <= v < (0, 6, 3),
    },
}

# Exceptions whose premise is how the release artifacts are compiled, not the
# build graph. RUSTSEC-2026-0620 (curve25519-dalek, AVX-512 backend): in the
# 4.0.0-4.1.3 line that backend is compiled in only by a nightly compiler (its
# build script emits cfg(nightly)), and then selected at run time on a CPU with
# avx512ifma and avx512vl. So the premise is that no release artifact is built
# with nightly or with that cfg: every release workflow's binder call must carry
# --require-stable and --forbid-dalek-nightly-cfg, nothing may force a dalek
# backend, and no rust-toolchain file may name nightly. The release workflows
# are the ones tooling/release-workflows.txt lists (see RELEASE_LIST below). A dalek version outside
# 4.0.0-4.1.3 changes how the backend is enabled: the premise no longer
# applies, and the exception must be re-assessed or removed.
STABLE_ONLY = {
    "RUSTSEC-2026-0620": {
        "package": "curve25519-dalek",
        "premise": lambda v: (4, 0, 0) <= v <= (4, 1, 3),
        "affected": lambda v: (1, 1, 0) <= v < (5, 1, 0),
    },
}
# The release workflows are listed in tooling/release-workflows.txt, not here,
# because the private repository and the public snapshot differ: the private
# tree builds release artifacts in publish-cli.yml and deploy-server.yml, and
# the public snapshot builds none (its overlay replaces the list with an empty
# one). The list is enforced both ways: every listed workflow must exist and
# carry the binder flags, every workflow with a binder call must be listed, and
# an empty list means no workflow may build or publish a release artifact.
RELEASE_LIST = os.path.join("tooling", "release-workflows.txt")
WORKFLOW_DIR = os.path.join(".github", "workflows")
# What a workflow that builds or publishes a release artifact contains, checked
# on each logical line (`\` continuations joined) that is not a comment. Used
# only when the list is empty.
RELEASE_MARKERS = (
    ("a bind-build-records call", re.compile(r"bind-build-records")),
    ("a release cargo build or install",
     re.compile(r"\bcargo\s+(\+\S+\s+)?(build|install)\b.*(--release\b|\s-r\b|--profile[=\s]+release\b)")),
    ("actions/upload-artifact", re.compile(r"actions/upload-artifact")),
    ("gh release", re.compile(r"\bgh\s+release\b")),
)
BINDER_FLAGS = ("--require-stable", "--forbid-dalek-nightly-cfg")
# Places a forced backend or a nightly toolchain could be set for a build.
BACKEND_SEARCH = (".cargo", ".github", "deploy", "bindings", "Cargo.toml")


def binder_calls(text):
    """Each bind-build-records.py call in a workflow, joined across `\` lines."""
    calls = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if "bind-build-records.py" in lines[i] and not lines[i].lstrip().startswith("#"):
            call = lines[i]
            while call.rstrip().endswith("\\") and i + 1 < len(lines):
                i += 1
                call = call.rstrip()[:-1] + " " + lines[i]
            calls.append(call)
        i += 1
    return calls


def logical_lines(text):
    """The non-comment lines of a workflow, each joined across `\` continuations."""
    out = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        if not lines[i].lstrip().startswith("#"):
            line = lines[i]
            while line.rstrip().endswith("\\") and i + 1 < len(lines):
                i += 1
                line = line.rstrip()[:-1] + " " + lines[i]
            out.append(line)
        i += 1
    return out


def release_list():
    """The workflow paths named in tooling/release-workflows.txt (may be empty).

    The file missing or unreadable fails closed: an absent list is not an empty
    one."""
    path = os.path.join(ROOT, RELEASE_LIST)
    if not os.path.isfile(path):
        raise InspectionFailed("%s is missing: it lists the release workflows (or says there are none)"
                               % RELEASE_LIST)
    listed = []
    for number, raw in enumerate(read_text(path).splitlines(), 1):
        entry = raw.split("#", 1)[0].strip()
        if not entry:
            continue
        norm = os.path.normpath(entry)
        if (os.path.isabs(entry) or os.path.dirname(norm) != WORKFLOW_DIR
                or not norm.endswith((".yml", ".yaml"))):
            raise InspectionFailed("%s:%d: %r is not a workflow file directly under %s"
                                   % (RELEASE_LIST, number, entry, WORKFLOW_DIR))
        if norm in listed:
            raise InspectionFailed("%s:%d: %s is listed twice" % (RELEASE_LIST, number, entry))
        listed.append(norm)
    return listed


def workflow_files():
    """Every file under .github/workflows, relative to the root. None at all fails closed."""
    base = os.path.join(ROOT, WORKFLOW_DIR)
    if not os.path.isdir(base):
        raise InspectionFailed("%s is missing, so no workflow could be inspected" % WORKFLOW_DIR)
    found = sorted(os.path.relpath(os.path.join(d, f), ROOT) for d, _, fs in os.walk(base) for f in fs)
    if not [f for f in found if f.endswith((".yml", ".yaml"))]:
        raise InspectionFailed("%s holds no workflow file, so no workflow could be inspected" % WORKFLOW_DIR)
    return found


def check_stable_only(ident, versions):
    entry = STABLE_ONLY[ident]
    package = entry["package"]
    held = versions.get(package, [])
    affected = [v for v in held if entry["affected"](_v(v))]
    if not affected:
        raise Violation("%s is ignored but Cargo.lock holds no affected version of %s (found: %s). The "
                        "exception is stale: remove it from .cargo/audit.toml and from this script."
                        % (ident, package, ", ".join(held) or "none"))
    outside = [v for v in affected if not entry["premise"](_v(v))]
    if outside:
        raise Violation("%s: Cargo.lock holds %s %s, outside the 4.0.0-4.1.3 line this exception's premise "
                        "describes. Re-assess the advisory for that version before keeping the exception."
                        % (ident, package, ", ".join(outside)))
    record = ["%s %s %s: in Cargo.lock, an affected version" % (ident, package, ", ".join(affected))]
    listed = release_list()
    workflows = workflow_files()
    for rel in listed:
        path = os.path.join(ROOT, rel)
        if not os.path.isfile(path):
            raise InspectionFailed("%s: release workflow %s is missing (listed in %s)" % (ident, rel, RELEASE_LIST))
        calls = binder_calls(read_text(path))
        if not calls:
            raise Violation("%s: %s has no bind-build-records.py call, so nothing refuses a nightly "
                            "build of its artifacts" % (ident, rel))
        for call in calls:
            missing = [f for f in BINDER_FLAGS if not re.search(re.escape(f) + r"(\s|$)", call)]
            if missing:
                raise Violation("%s: a bind-build-records.py call in %s lacks %s"
                                % (ident, rel, ", ".join(missing)))
        record.append("%s %s: %d binder call(s), each with %s" % (ident, rel, len(calls), " ".join(BINDER_FLAGS)))
    if listed:
        unlisted = [rel for rel in workflows if rel not in listed and binder_calls(read_text(os.path.join(ROOT, rel)))]
        if unlisted:
            raise Violation("%s: %s call(s) bind-build-records.py but %s does not list it: an unlisted release "
                            "workflow, whose binder flags nothing checks. List it." % (ident, ", ".join(unlisted),
                                                                                       RELEASE_LIST))
        record.append("%s: %s lists %d release workflow(s); all %d file(s) under %s checked, every one with a "
                      "binder call is listed" % (ident, RELEASE_LIST, len(listed), len(workflows), WORKFLOW_DIR))
    else:
        for rel in workflows:
            lines = logical_lines(read_text(os.path.join(ROOT, rel)))
            for what, pattern in RELEASE_MARKERS:
                hit = [line for line in lines if pattern.search(line)]
                if hit:
                    raise Violation("%s: %s lists no release workflows, so this repository builds no release "
                                    "artifacts, but %s builds or publishes one (%s: %r)"
                                    % (ident, RELEASE_LIST, rel, what, hit[0].strip()[:120]))
        record.append("%s: %s lists no release workflows (this repository builds no release artifacts); all %d "
                      "file(s) under %s checked, none builds or publishes one"
                      % (ident, RELEASE_LIST, len(workflows), WORKFLOW_DIR))
    for name in ("rust-toolchain", "rust-toolchain.toml"):
        path = os.path.join(ROOT, name)
        if os.path.isfile(path) and "nightly" in read_text(path):
            raise Violation("%s: %s names a nightly toolchain" % (ident, name))
    hits = []
    for rel in BACKEND_SEARCH:
        base = os.path.join(ROOT, rel)
        paths = [base] if os.path.isfile(base) else [os.path.join(d, f) for d, _, fs in os.walk(base) for f in fs]
        for path in paths:
            try:
                text = read_text(path)
            except Exception:
                continue
            if "curve25519_dalek_backend" in text:
                hits.append(os.path.relpath(path, ROOT))
    if hits:
        raise Violation("%s: a dalek backend is forced in %s" % (ident, ", ".join(sorted(hits))))
    record.append("%s: no rust-toolchain file names nightly; no forced dalek backend" % ident)
    return record


# Exceptions that already existed. They are known here so that the list in
# `.cargo/audit.toml` cannot grow unnoticed; this script does not enforce their
# premises (RUSTSEC-2023-0071 is checked by check-advisories.sh).
LEGACY = (
    "RUSTSEC-2023-0071",
    "RUSTSEC-2026-0173",
    "RUSTSEC-2025-0134",
)

SCOPES = (
    ("all-features", ("--all-features",)),
    ("default-features", ()),
    ("no-default-features", ("--no-default-features",)),
)

# Crates that must be in each scope's graph, by package name.
CONTROLS = {
    "all-features": ("sqlx", "tokio", "reqwest"),
    "default-features": ("tokio", "reqwest"),
    "no-default-features": (),
}
# Distinct package names a scope must list at least (measured 2026-12-01: 323, 284, 284).
FLOORS = {"all-features": 200, "default-features": 150, "no-default-features": 150}
# Workspace members that must be listed (path packages).
MEMBER_CONTROLS = ("tacenta-accounts", "tacenta-client", "tacenta-server")


class Violation(Exception):
    """The premise is violated."""


class InspectionFailed(Exception):
    """The graph could not be inspected, or did not look like a graph."""


def read_text(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except (OSError, UnicodeDecodeError) as error:
        raise InspectionFailed("cannot read %s: %s" % (path, error))


def configured_ignores():
    """The advisory ids in `[advisories] ignore = [...]`, comments excluded."""
    text = read_text(AUDIT_TOML)
    uncommented = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
    if len(re.findall(r"^\s*\[advisories\]\s*$", uncommented, re.M)) != 1:
        raise InspectionFailed(".cargo/audit.toml: expected exactly one [advisories] table")
    match = re.search(r"^\s*ignore\s*=\s*\[(.*?)\]", uncommented, re.M | re.S)
    if not match:
        raise InspectionFailed(".cargo/audit.toml: no `ignore = [...]` list found")
    body = match.group(1)
    ids = re.findall(r'"([^"]*)"', body)
    for found in ids:
        if not re.fullmatch(r"RUSTSEC-\d{4}-\d{4}", found):
            raise InspectionFailed(".cargo/audit.toml: ignore entry %r is not an advisory id" % found)
    leftover = re.sub(r'"[^"]*"\s*,?', "", body).strip()
    if leftover:
        raise InspectionFailed(".cargo/audit.toml: ignore list holds something other than quoted ids: %r" % leftover[:60])
    return ids


def lock_versions():
    """package name -> versions listed in Cargo.lock."""
    text = read_text(LOCKFILE)
    found = {}
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"', block, re.M)
        version = re.search(r'^version = "([^"]+)"', block, re.M)
        if not name or not version:
            raise InspectionFailed("Cargo.lock: a [[package]] block has no name or version")
        found.setdefault(name.group(1), []).append(version.group(1))
    if not found:
        raise InspectionFailed("Cargo.lock lists no packages")
    return found


LINE = re.compile(r"^([A-Za-z0-9_][A-Za-z0-9_.-]*) v([0-9]+\.[0-9]+\.[0-9]+[^\s]*)(\s.*)?$")


def tree(flags):
    """Package names and versions that `cargo tree` lists for one scope."""
    cargo = os.environ.get("CARGO", "cargo")
    command = [cargo, "tree", "--locked", "--workspace", "--target", "all",
               "-e", "normal,build,dev", "--prefix", "none", "--charset", "ascii",
               "--format", "{p}", "--manifest-path", MANIFEST] + list(flags)
    shown = " ".join(flags) or "(default features)"
    try:
        run = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             universal_newlines=True)
    except OSError as error:
        raise InspectionFailed("cannot run %s: %s" % (cargo, error))
    if run.returncode != 0:
        tail = " ".join(run.stderr.strip().splitlines()[-2:])[:240]
        raise InspectionFailed("`cargo tree %s` exited %d: %s" % (shown, run.returncode, tail))
    if not run.stdout.strip():
        raise InspectionFailed("`cargo tree %s` printed nothing" % shown)
    packages = {}
    members = set()
    for raw in run.stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        match = LINE.match(line)
        if not match:
            raise InspectionFailed("`cargo tree %s` printed a line this check does not recognise: %r"
                                   % (shown, line[:100]))
        name, version, rest = match.group(1), match.group(2), (match.group(3) or "")
        packages.setdefault(name, set()).add(version)
        if rest.lstrip().startswith("(/") or rest.lstrip().startswith("(\\"):
            members.add(name)
    return packages, members


def check():
    record = []
    ignores = configured_ignores()
    known = set(LOCK_ONLY) | set(LEGACY) | set(STABLE_ONLY)
    unknown = [i for i in ignores if i not in known]
    if unknown:
        raise Violation("`.cargo/audit.toml` ignores %s, which tooling/check-lock-only-exceptions.py does not "
                        "list. An exception is added in this script and in audit.toml together, with its "
                        "premise, or not at all." % ", ".join(sorted(unknown)))
    active = [i for i in ignores if i in LOCK_ONLY]
    versions = lock_versions()
    for ident in [i for i in ignores if i in STABLE_ONLY]:
        record.extend(check_stable_only(ident, versions))
    for ident in active:
        package = LOCK_ONLY[ident]["package"]
        affected = [v for v in versions.get(package, []) if LOCK_ONLY[ident]["affected"](_v(v))]
        if not affected:
            raise Violation("%s is ignored but Cargo.lock holds no affected version of %s (found: %s). The "
                            "exception is stale: remove it from .cargo/audit.toml and from this script."
                            % (ident, package, ", ".join(versions.get(package, [])) or "none"))
        record.append("%s %s %s: in Cargo.lock, an affected version" % (ident, package, ", ".join(affected)))
    violations = []
    for scope, flags in SCOPES:
        packages, members = tree(flags)
        missing = [m for m in MEMBER_CONTROLS if m not in members]
        if missing:
            raise InspectionFailed("%s: workspace members not listed: %s" % (scope, ", ".join(missing)))
        absent = [c for c in CONTROLS[scope] if c not in packages]
        if absent:
            raise InspectionFailed("%s: control crates missing from the graph (%s): feature resolution may "
                                   "not have run; if the crate was removed on purpose, update CONTROLS"
                                   % (scope, ", ".join(absent)))
        if len(packages) < FLOORS[scope]:
            raise InspectionFailed("%s: only %d distinct packages listed, below the floor of %d: the listing may "
                                   "be truncated" % (scope, len(packages), FLOORS[scope]))
        record.append("scope %s: %d packages (%d workspace members); controls present"
                      % (scope, len(packages), len(members)))
        for ident in active:
            package = LOCK_ONLY[ident]["package"]
            if package in packages:
                violations.append("%s: %s %s is in the %s build graph (see: cargo tree --locked --workspace %s "
                                  "--target all -e normal,build,dev -i %s)"
                                  % (ident, package, ", ".join(sorted(packages[package])), scope,
                                     " ".join(flags), package))
    if violations:
        raise Violation("\n".join(violations))
    for ident in active:
        record.append("%s %s: absent from all %d scopes (not fixed: the package remains in Cargo.lock)"
                      % (ident, LOCK_ONLY[ident]["package"], len(SCOPES)))
    return record


def main():
    header = ("lock-only exceptions: workspace=%s; scopes=%s; cargo tree --workspace --target all -e normal,build,dev --locked"
              % (os.path.basename(ROOT) or ROOT, ", ".join(s for s, _ in SCOPES)))
    print(header)
    try:
        for line in check():
            print("  " + line)
    except Violation as error:
        print("ERROR: lock-only exception premise violated:\n" + str(error), file=sys.stderr)
        return 1
    except InspectionFailed as error:
        print("ERROR: FAILED CLOSED: the build graph could not be inspected: %s" % error, file=sys.stderr)
        return 2
    except Exception as error:  # anything unexpected must also fail the check
        print("ERROR: FAILED CLOSED: unexpected %s: %s" % (type(error).__name__, error), file=sys.stderr)
        return 2
    print("lock-only exceptions: premise holds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
