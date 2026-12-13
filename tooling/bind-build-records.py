#!/usr/bin/env python3
"""Bind each release artifact to the build record and the exact cargo invocation
that produced it.

    bind-build-records.py --artifacts DIR --records DIR --out FILE
                          [--glob 'tacenta-*'] [--expect-commit SHA]
                          [--require-stable] [--expect-release NAME=VERSION ...]
                          [--require-no-reuse NAME ...] [--forbid-dalek-nightly-cfg]
                          [--require-image] [--require-image-digest]
                          [--allow-dirty-tree]

For every artifact in --artifacts there must be, in --records, the record
`<artifact>.probe.txt` (written by build-probe.sh/.ps1 right after the build)
and the cargo JSON of that build, `<artifact>.cargo.jsonl` (the standard output
of the exact `cargo build --message-format=json-render-diagnostics` invocation).
The set is refused unless, for each artifact:

  * every record key is on the allowlist (an environment dump would show up as
    unknown keys, so it is refused, not ignored);
  * the record names the artifact; its checksum and size equal the file's; and
    the executable that cargo reported for the binary, hashed at build time,
    equals the artifact, so the artifact is that invocation's output;
  * the cargo JSON file is the one the record names (checksum);
  * the artifact carries exactly one compiler commit hash in its `/rustc/<hash>/`
    paths and it equals the record's rustc commit hash;
  * the probe found the binary's manifest inside the checkout and the executable
    in the recorded target directory (the probe's findings); cargo's own
    executable path is in the target triple's release directory for a cross
    build, and for a host build the target is the compiler's host; the checkout
    had no tracked changes (unless
    --allow-dirty-tree); and all artifacts come from one commit (and the
    expected one, with --expect-commit);
  * the invocation's JSON holds exactly one curve25519-dalek library unit and
    one dalek build-script event (so its configuration is not ambiguous), or
    no trace of curve25519-dalek at all (no unit, no build-script event): the
    binary does not link it, which is recorded, and is refused if the artifact
    names the crate anyway. Cargo reports every unit of the invocation's graph,
    reused ones included, so an absent unit is an absent dependency.

What the cargo JSON establishes, and what it does not. From the invocation's
own messages the binding takes: the binary's package and target, its profile
and features; dalek's package, its library profile and features, and the cfgs
and env its build script emitted; and, for every unit, whether cargo compiled it
in this invocation (`fresh: false`) or reused an earlier artifact (`fresh:
true`). The JSON does not carry the effective rustc flags. The record's
allowlisted variables and the checksums and key names of the cargo config files
are reported as a partial list of flag sources, not as the effective flags.
The JSON kept beside the record is a reduced copy (allowlisted message fields,
home directory as ~); build-script `env` is not kept or reported.

Source boundary: the commit plus "no tracked changes" says the tracked files
were the committed ones. It does not cover untracked or ignored files, generated
inputs, the cargo registry and git caches, the toolchain's own files, or the
build host. That boundary is written into the output.

Exit status: 0 bound; 1 refused; 2 could not inspect. Standard library only.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ALLOWED_KEYS = {
    "probe_version", "artifact", "artifact_sha256", "artifact_size", "target",
    "probed_at_utc", "rustc_first_line", "rustc_release", "rustc_commit_hash",
    "rustc_commit_date", "rustc_host", "rustc_llvm", "cargo_version",
    "active_toolchain", "git_commit", "git_tracked_changes", "uname", "image_ref",
    "image_id", "image_digest", "cargo_config.none",
    "build.cargo_json", "build.cargo_json_sha256", "build.bin", "build.executable",
    "build.executable_sha256", "build.manifest_in_checkout",
    "build.executable_in_target_dir", "build.executable_in_triple_dir",
    "build.cargo_json_original_sha256", "builder_version", "build.executable_cargo",
    "image_resolution",
}
ENV_NAMES = {
    "RUSTUP_TOOLCHAIN", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_TARGET", "CARGO_TARGET_DIR", "CARGO_INCREMENTAL", "RUSTC", "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER", "RUSTDOCFLAGS", "CARGO_NET_OFFLINE", "RUSTC_BOOTSTRAP",
    "CARGO_BUILD_RUSTC", "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_TARGET_DIR", "CARGO_HOST_RUSTFLAGS",
    "CC", "CXX", "CFLAGS", "CXXFLAGS", "LDFLAGS", "MACOSX_DEPLOYMENT_TARGET", "IPHONEOS_DEPLOYMENT_TARGET",
}
ENV_PATTERNS = (
    re.compile(r"^CARGO_TARGET_[A-Z0-9_]+_(RUSTFLAGS|LINKER)$"),
    re.compile(r"^CARGO_PROFILE_[A-Z0-9_]+$"),
)
GITHUB_NAMES = {
    "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_WORKFLOW", "GITHUB_JOB",
    "GITHUB_REF_NAME", "RUNNER_NAME", "RUNNER_OS", "RUNNER_ARCH",
}
KEY_PATTERNS = (re.compile(r"^cargo_config\.[0-9]+$"), re.compile(r"^build\.path_map\.[0-9]+$"))
IMAGE_RESOLUTIONS = {"resolved", "base-only: custom pre-build image not resolved"}
# Record fields the binder checks against the files in front of it (the artifact,
# the reduced cargo JSON). Every OTHER field in a record is the probe's statement,
# taken on trust; the output lists those per artifact, so the list is complete by
# construction rather than by enumeration.
CROSS_CHECKED = {
    "probe_version": "known version",
    "artifact": "equals the artifact's file name",
    "artifact_sha256": "equals the artifact's SHA-256",
    "artifact_size": "equals the artifact's size",
    "build.executable_sha256": "equals the artifact's SHA-256 (the hashing itself was done by the probe)",
    "rustc_commit_hash": "equals the single compiler marker the artifact carries",
    "build.cargo_json": "is <artifact>.cargo.jsonl",
    "build.cargo_json_sha256": "equals the SHA-256 of the reduced cargo JSON",
    "build.executable_cargo": "equals the executable in the reduced cargo JSON",
    "build.executable": "equals build.executable_cargo with the recorded build.path_map entries applied",
}
PARTLY_CHECKED = {
    "target": "cargo's executable path names it, or it equals rustc_host for a host build",
    "build.executable_in_triple_dir": "re-derived only as far as the target check above",
    "build.bin": "selects one executable in the cargo JSON; its name is not checked against anything else",
    "image_resolution": "must be one of the known values; its truth is the workflow's statement",
    "image_id": "must be a sha256 id; that it is the image used is the workflow's statement",
    "git_commit": "must be 40-hex and the same for every artifact (and --expect-commit); read by the probe",
}
TRUST_NOTES = [
    "some fields taken on the probe's word are also gates (build.manifest_in_checkout must be true; build.executable_in_target_dir must not be false; git_tracked_changes must be 0 unless --allow-dirty-tree; image_ref is required when an image is required or any image field is present; rustc_release is compared under --require-stable and --expect-release): the gate tests the probe's statement, not an independent fact",
    "build.path_map entries are applied by the binder, but it cannot check that they match the container's mounts or the workflow's --map-prefix values",
    "the reduced cargo JSON is taken as a faithful reduction of the original; build.cargo_json_original_sha256 cannot be checked because the original is not kept",
]
HEX40 = re.compile(r"^[0-9a-f]{40}$")
RUSTC_PATH = re.compile(rb"/rustc/([0-9a-f]{40})/")
STABLE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
DALEK_LIB = "curve25519_dalek"
# The crate's name as a binary that links it carries it (panic locations name
# the source path, curve25519-dalek-<version>/src/...; symbols curve25519_dalek).
DALEK_IN_ARTIFACT = re.compile(rb"curve25519[-_]dalek")
SOURCE_BOUNDARY = ("The record names the commit and states that the checkout had no tracked changes. "
                   "It does not establish the absence of untracked or ignored files, generated inputs, "
                   "the contents of the cargo registry and git caches, the toolchain's own files, "
                   "or anything else on the build host.")


class Refused(Exception):
    """A rule failed: the set is not bound."""


class CouldNotInspect(Exception):
    """An input could not be read."""


def key_allowed(key):
    if key in ALLOWED_KEYS:
        return True
    if key.startswith("env."):
        name = key[4:]
        return name in ENV_NAMES or any(p.match(name) for p in ENV_PATTERNS)
    if key.startswith("github."):
        return key[7:] in GITHUB_NAMES
    return any(p.match(key) for p in KEY_PATTERNS)


def read_bytes(path):
    try:
        return path.read_bytes()
    except OSError as error:
        raise CouldNotInspect("%s: %s" % (path.name, error))


def parse_record(path):
    try:
        text = read_bytes(path).decode("utf-8")
    except UnicodeDecodeError as error:
        raise CouldNotInspect("%s: %s" % (path.name, error))
    fields = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        if "=" not in line:
            raise Refused("%s line %d: not key=value (a truncated or corrupted record)" % (path.name, number))
        key, value = line.split("=", 1)
        if not key_allowed(key):
            raise Refused("%s line %d: key %r is not on the allowlist" % (path.name, number, key))
        if key in fields:
            raise Refused("%s line %d: duplicate key %r" % (path.name, number, key))
        fields[key] = value
    return fields


def read_invocation(path, bin_name, name):
    """The facts the invocation's own JSON messages establish."""
    data = read_bytes(path)
    messages = []
    for number, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
        line = line.strip().lstrip("\ufeff")
        if not line.startswith("{"):
            continue
        try:
            messages.append(json.loads(line))
        except ValueError:
            raise Refused("%s: line %d of the cargo JSON is not JSON" % (name, number))
    artifacts = [m for m in messages if m.get("reason") == "compiler-artifact"]
    if not artifacts:
        raise Refused("%s: the cargo JSON has no compiler-artifact messages" % name)
    bins = [m for m in artifacts if (m.get("target") or {}).get("name") == bin_name
            and "bin" in (m.get("target") or {}).get("kind", []) and m.get("executable")]
    if len(bins) != 1:
        raise Refused("%s: expected one executable for bin %r in the cargo JSON, found %d" % (name, bin_name, len(bins)))
    finished = [m for m in messages if m.get("reason") == "build-finished"]
    if len(finished) != 1 or finished[0].get("success") is not True:
        raise Refused("%s: the cargo JSON does not end in one successful build-finished message" % name)
    # dalek is found by its library target name, which does not depend on where
    # the crate came from (registry, git or path package ids differ in form).
    dalek_libs = [m for m in artifacts if (m.get("target") or {}).get("name") == DALEK_LIB
                  and "lib" in (m.get("target") or {}).get("kind", [])]
    dalek_ids = {m.get("package_id") for m in dalek_libs}
    dalek_scripts = [m for m in messages if m.get("reason") == "build-script-executed"
                     and m.get("package_id") in dalek_ids]
    reused = sorted(m.get("package_id", "?") + " :: " + (m.get("target") or {}).get("name", "?")
                    for m in artifacts if m.get("fresh"))
    units = {"compiled_in_this_invocation": sum(1 for m in artifacts if not m.get("fresh")),
             "reused_from_earlier_builds": len(reused), "reused": reused}
    b = bins[0]
    binary = {"package_id": b.get("package_id"), "target": b.get("target", {}).get("name"),
              "kind": b.get("target", {}).get("kind"), "profile": b.get("profile"),
              "features": b.get("features"), "fresh": bool(b.get("fresh"))}
    if not dalek_libs:
        # Not linked, unless anything else of the crate is here: its derive
        # macro, or a build script under its name, without the library is a
        # configuration this check cannot read, so it is refused.
        traces = [m for m in artifacts if ((m.get("target") or {}).get("name") or "").startswith(DALEK_LIB)]
        traces += [m for m in messages if m.get("reason") == "build-script-executed"
                   and "curve25519-dalek" in (m.get("package_id") or "")]
        if traces:
            raise Refused("%s: dalek's configuration is ambiguous or missing in this invocation "
                          "(no library unit, but %d other unit(s) or build-script event(s) of the crate)"
                          % (name, len(traces)))
        return {"binary": binary, "dalek": None, "executable": b.get("executable"), "units": units}
    if len(dalek_libs) != 1 or len(dalek_scripts) != 1:
        raise Refused("%s: dalek's configuration is ambiguous or missing in this invocation "
                      "(%d library units, %d build-script events)" % (name, len(dalek_libs), len(dalek_scripts)))
    lib, script = dalek_libs[0], dalek_scripts[0]
    cfgs = list(script.get("cfgs", []))
    backend = None
    for c in cfgs:
        match = re.match(r'^curve25519_dalek_backend="([^"]*)"$', c)
        if match:
            backend = match.group(1)
    return {
        "binary": binary,
        "dalek": {"package_id": lib.get("package_id"), "lib_profile": lib.get("profile"),
                  "lib_features": lib.get("features"), "lib_fresh": bool(lib.get("fresh")),
                  "build_script_cfgs": cfgs,
                  "backend_cfg": backend, "nightly_cfg_emitted": "nightly" in cfgs},
        "executable": b.get("executable"),
        "units": units,
    }


def bind_one(artifact, rec_dir, args):
    name = artifact.name
    fields = parse_record(rec_dir / (name + ".probe.txt"))
    data = read_bytes(artifact)
    digest, size = hashlib.sha256(data).hexdigest(), len(data)
    markers = sorted({m.decode("ascii") for m in RUSTC_PATH.findall(data)})

    def need(key):
        if not fields.get(key):
            raise Refused("%s: record has no %r" % (name, key))
        return fields[key]

    if need("probe_version") != "1":
        raise Refused("%s: unknown probe_version %r" % (name, fields["probe_version"]))
    if need("artifact") != name:
        raise Refused("%s: record is for %r" % (name, fields["artifact"]))
    if need("artifact_sha256") != digest:
        raise Refused("%s: record checksum %s does not equal the file's %s" % (name, fields["artifact_sha256"], digest))
    if need("artifact_size") != str(size):
        raise Refused("%s: record size %s does not equal the file's %d" % (name, fields["artifact_size"], size))
    if need("build.executable_sha256") != digest:
        raise Refused("%s: the executable cargo reported for this invocation is not this artifact" % name)
    commit = need("rustc_commit_hash")
    if not HEX40.match(commit):
        raise Refused("%s: rustc_commit_hash %r is not a 40-hex commit" % (name, commit))
    need("rustc_release"); need("cargo_version"); need("target")
    if not HEX40.match(need("git_commit")):
        raise Refused("%s: git_commit %r is not a 40-hex commit" % (name, fields["git_commit"]))
    if need("build.manifest_in_checkout") != "true":
        raise Refused("%s: the binary's manifest is not inside the recorded checkout" % name)
    if fields.get("build.executable_in_target_dir") == "false":
        raise Refused("%s: the executable was not in the recorded target directory" % name)
    if need("build.executable_in_triple_dir") == "false":
        raise Refused("%s: the executable was not in the %s directory" % (name, fields["target"]))
    if need("git_tracked_changes") != "0" and not args.allow_dirty_tree:
        raise Refused("%s: the checkout had %s tracked change(s) at build time" % (name, fields["git_tracked_changes"]))

    if need("build.cargo_json") != name + ".cargo.jsonl":
        raise Refused("%s: build.cargo_json must name %s.cargo.jsonl" % (name, name))
    json_path = rec_dir / fields["build.cargo_json"]
    if hashlib.sha256(read_bytes(json_path)).hexdigest() != need("build.cargo_json_sha256"):
        raise Refused("%s: the cargo JSON file is not the one the record names" % name)
    invocation = read_invocation(json_path, need("build.bin"), name)
    exe = invocation.pop("executable") or ""
    target = fields["target"]
    if "/%s/release/" % target in exe.replace("\\", "/"):
        pass  # built with --target: cargo's own path names the recorded triple
    elif fields["build.executable_in_triple_dir"] == "host-build":
        if target != need("rustc_host"):
            raise Refused("%s: recorded as a host build for %s, but the compiler's host is %s" % (name, target, fields["rustc_host"]))
    else:
        raise Refused("%s: cargo's executable path %s is not in the %s release directory" % (name, exe, target))
    # L4: the record's path as cargo reported it must be cargo's path in the JSON,
    # and the host path must be that path with the recorded mappings applied.
    if need("build.executable_cargo") != exe:
        raise Refused("%s: the record's cargo-reported executable differs from the cargo JSON's" % name)
    mapped = exe
    for key in sorted((k for k in fields if k.startswith("build.path_map.")), key=lambda k: int(k.rsplit(".", 1)[1])):
        frm, _, to = fields[key].partition("=")
        if mapped.startswith(frm + "/"):
            mapped = to + mapped[len(frm):]
    if need("build.executable") != mapped:
        raise Refused("%s: the record's executable is not cargo's path with the recorded mappings applied" % name)

    if not markers:
        raise Refused("%s: the artifact carries no /rustc/<hash>/ marker; the compiler is unresolved" % name)
    if len(markers) > 1:
        raise Refused("%s: the artifact carries several compiler markers %s; the compiler is unresolved" % (name, markers))
    if markers[0] != commit:
        raise Refused("%s: the artifact's compiler marker %s differs from the record's %s" % (name, markers[0], commit))

    release = fields["rustc_release"]
    if args.require_stable and not STABLE.match(release):
        raise Refused("%s: rustc release %r is not a plain stable version" % (name, release))
    if name in args.expect and release != args.expect[name]:
        raise Refused("%s: rustc release %r is not the expected %r" % (name, release, args.expect[name]))
    if name in args.require_no_reuse and invocation["units"]["reused_from_earlier_builds"]:
        raise Refused("%s: %d unit(s) were reused from an earlier build, e.g. %s"
                      % (name, invocation["units"]["reused_from_earlier_builds"], invocation["units"]["reused"][0]))
    if invocation["dalek"] is None:
        # The build linked no dalek: the artifact must not carry it either.
        if DALEK_IN_ARTIFACT.search(data):
            raise Refused("%s: the build linked no curve25519-dalek, but the artifact names it" % name)
    elif args.forbid_dalek_nightly_cfg and invocation["dalek"]["nightly_cfg_emitted"]:
        raise Refused("%s: curve25519-dalek's build script emitted cfg(nightly)" % name)

    image = None
    if args.require_image or any(k in fields for k in ("image_ref", "image_id", "image_digest", "image_resolution")):
        image_id, image_digest = fields.get("image_id", ""), fields.get("image_digest", "")
        # Any recorded image must be complete enough to say what it was.
        if not re.match(r"^sha256:[0-9a-f]{64}$", image_id):
            raise Refused("%s: no resolved image id (sha256:...) in the record" % name)
        if not fields.get("image_ref"):
            raise Refused("%s: no image_ref in the record" % name)
        if args.require_image_digest and not re.search(r"@sha256:[0-9a-f]{64}$", image_digest):
            raise Refused("%s: no registry digest (name@sha256:...) in the record" % name)
        resolution = fields.get("image_resolution", "")
        if resolution not in IMAGE_RESOLUTIONS:
            raise Refused("%s: image_resolution %r is not one of %s" % (name, resolution, sorted(IMAGE_RESOLUTIONS)))
        if args.require_image and resolution != "resolved":
            raise Refused("%s: the build image is only partly resolved (%s)" % (name, resolution))
        image = {"ref": fields.get("image_ref"), "id": image_id or None, "registry_digest": image_digest or None,
                 "resolution": resolution}

    flags = {k: v for k, v in sorted(fields.items()) if k.startswith(("env.", "cargo_config."))}
    return {
        "artifact": name, "sha256": digest, "size": size,
        "compiler_marker_in_artifact": markers[0],
        "toolchain": {k: fields.get(k) for k in ("rustc_first_line", "rustc_release", "rustc_commit_hash",
                                                  "rustc_host", "rustc_llvm", "cargo_version", "active_toolchain")},
        "target": fields["target"],
        "source": {"git_commit": fields["git_commit"], "tracked_changes": fields["git_tracked_changes"],
                   "boundary": SOURCE_BOUNDARY},
        "invocation": invocation,
        "recorded_flag_sources_partial_not_established_by_cargo_json": flags,
        "image": image,
        "builder_version": fields.get("builder_version"),
        "fields_cross_checked": {k: CROSS_CHECKED[k] for k in sorted(fields) if k in CROSS_CHECKED},
        "fields_partly_checked": {k: PARTLY_CHECKED[k] for k in sorted(fields) if k in PARTLY_CHECKED},
        "fields_taken_on_the_probes_word": sorted(k for k in fields if k not in CROSS_CHECKED and k not in PARTLY_CHECKED),
        "trust_notes": TRUST_NOTES,
        "record": fields,
    }


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--artifacts", required=True)
    ap.add_argument("--records", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--glob", default="tacenta-*")
    ap.add_argument("--expect-commit")
    ap.add_argument("--require-stable", action="store_true")
    ap.add_argument("--expect-release", action="append", default=[], metavar="NAME=VERSION")
    ap.add_argument("--require-no-reuse", action="append", default=[], metavar="NAME")
    ap.add_argument("--forbid-dalek-nightly-cfg", action="store_true")
    ap.add_argument("--require-image", action="store_true")
    ap.add_argument("--require-image-digest", action="store_true")
    ap.add_argument("--allow-dirty-tree", action="store_true")
    args = ap.parse_args(argv)
    args.expect = {}
    for item in args.expect_release:
        if "=" not in item:
            print("bad --expect-release %r" % item, file=sys.stderr)
            return 2
        key, value = item.split("=", 1)
        args.expect[key] = value
    try:
        art_dir, rec_dir = Path(args.artifacts), Path(args.records)
        if not art_dir.is_dir() or not rec_dir.is_dir():
            raise CouldNotInspect("artifacts or records directory missing")
        matched = sorted(p for p in art_dir.glob(args.glob) if p.name != "SHA256SUMS")
        odd = [p.name for p in matched if p.is_symlink() or not p.is_file()]
        if odd:
            raise Refused("entries that are not regular files match %r and would be published unbound: %s" % (args.glob, ", ".join(odd)))
        artifacts = matched
        if not artifacts:
            raise CouldNotInspect("no artifacts match %r in %s" % (args.glob, art_dir))
        names = {p.name for p in artifacts}
        records = {p.name[:-len(".probe.txt")] for p in rec_dir.glob("*.probe.txt")}
        extra = sorted(records - names)
        if extra:
            raise Refused("records with no artifact in front of us: %s" % ", ".join(extra))
        bound = []
        for artifact in artifacts:
            if artifact.name not in records:
                raise Refused("%s: no build record" % artifact.name)
            bound.append(bind_one(artifact, rec_dir, args))
        commits = sorted({b["source"]["git_commit"] for b in bound})
        if len(commits) != 1:
            raise Refused("the artifacts were built from different commits: %s" % ", ".join(commits))
        if args.expect_commit and commits[0] != args.expect_commit:
            raise Refused("the artifacts were built from %s, not the expected %s" % (commits[0], args.expect_commit))
        result = {
            "schema": "tacenta-build-records/2",
            "policy": {"expect_commit": args.expect_commit, "require_stable": args.require_stable,
                       "expect_release": args.expect, "require_no_reuse": sorted(args.require_no_reuse),
                       "forbid_dalek_nightly_cfg": args.forbid_dalek_nightly_cfg,
                       "require_image": args.require_image, "require_image_digest": args.require_image_digest,
                       "allow_dirty_tree": args.allow_dirty_tree},
            "artifacts": bound,
        }
        Path(args.out).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except Refused as error:
        print("REFUSED: %s" % error, file=sys.stderr)
        return 1
    except CouldNotInspect as error:
        print("COULD NOT INSPECT: %s" % error, file=sys.stderr)
        return 2
    except Exception as error:  # anything unexpected is a refusal to vouch
        print("COULD NOT INSPECT (unexpected %s): %s" % (type(error).__name__, error), file=sys.stderr)
        return 2
    print("bound %d artifact(s): %s" % (len(bound), ", ".join(b["artifact"] for b in bound)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
