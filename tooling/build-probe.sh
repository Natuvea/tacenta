#!/usr/bin/env bash
# Record how one release artifact was built: an allowlist of toolchain and build
# configuration fields, bound to the artifact's checksum. Not an environment dump.
#
#   build-probe.sh --artifact PATH --triple TRIPLE --out RECORD
#                  --cargo-json FILE --bin NAME [--target-dir DIR]
#                  [--map-prefix FROM=TO] [--image-ref REF --image-id ID --image-digest D]
#
# FILE is the standard output of the exact `cargo build` invocation that made
# the artifact, run with `--message-format=json-render-diagnostics`. It is kept
# beside the record (`<artifact>.cargo.jsonl`) and the binder reads package,
# target, profile, features, build-script events and fresh/reused units from it.
# This script takes from it only the executable cargo reported for `--bin`, and
# hashes that file: it must be the artifact. --map-prefix translates paths when
# the build ran in a container with the checkout mounted elsewhere (cross).
#
# Run it AFTER the build, in the same shell/container and with the same toolchain
# selection that produced the artifact. The binder (`bind-build-records.py`)
# later checks the record against the artifact itself. The compiler commit hash
# is checked against the one the artifact carries; the other toolchain fields
# (cargo version, active toolchain, variables) are read when this script runs and
# are not themselves tied to the build, so run it in the same shell straight
# after the build.
#
# **Allowlist, by construction.** Every line this script prints is one of the
# fixed keys below. Environment variables are looked up by NAME from a fixed
# list (plus two name patterns for per-target and per-profile cargo settings);
# the environment is never listed, so a secret that is in it cannot be printed.
# The binder rejects any key it does not know, which is the second lock.
#
# Records are plain `key=value` lines, one value per line, so the same format is
# written by the PowerShell twin (`build-probe.ps1`) on Windows.
set -u

artifact="" triple="" out="" target_dir="" image_ref="" image_id="" image_digest="" cargo_json="" bin="" map_prefix="" builder_version="" image_resolution=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --artifact)     artifact=$2; shift 2 ;;
    --triple)       triple=$2; shift 2 ;;
    --out)          out=$2; shift 2 ;;
    --target-dir)   target_dir=$2; shift 2 ;;
    --image-ref)    image_ref=$2; shift 2 ;;
    --image-id)     image_id=$2; shift 2 ;;
    --image-digest) image_digest=$2; shift 2 ;;
    --cargo-json)   cargo_json=$2; shift 2 ;;
    --bin)          bin=$2; shift 2 ;;
    --builder-version) builder_version=$2; shift 2 ;;
    --image-resolution) image_resolution=$2; shift 2 ;;
    --map-prefix)   map_prefix="$map_prefix$2
"; shift 2 ;;
    *) echo "build-probe: unknown argument $1" >&2; exit 2 ;;
  esac
done
[ -n "$artifact" ] && [ -n "$triple" ] && [ -n "$out" ] && [ -n "$cargo_json" ] && [ -n "$bin" ] || {
  echo "usage: build-probe.sh --artifact PATH --triple TRIPLE --out RECORD --cargo-json FILE --bin NAME" >&2
  echo "                      [--target-dir DIR] [--map-prefix FROM=TO] [--image-ref R --image-id I --image-digest D]" >&2
  exit 2
}
[ -f "$cargo_json" ] || { echo "build-probe: cargo JSON output $cargo_json not found" >&2; exit 2; }
[ -f "$artifact" ] || { echo "build-probe: artifact $artifact not found" >&2; exit 2; }

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}
size_of() { wc -c < "$1" | tr -d ' '; }
# One physical line per value: no value may carry a newline or a leading `=`.
one_line() { tr '\r\n' '  ' | sed 's/[[:space:]][[:space:]]*/ /g; s/^ //; s/ $//'; }
# Replace the home directory with ~ (a literal match, not a pattern); skip a
# home of "" or "/", which would rewrite every path.
home_to_tilde() {
  case "${HOME:-}" in ""|/) cat ;; *) H="$HOME" perl -pe 's/\Q$ENV{H}\E/~/g' ;; esac
}

tmp="$out.partial"
mkdir -p "$(dirname "$out")"
: > "$tmp"
emit() { printf '%s=%s\n' "$1" "$2" >> "$tmp"; }

emit probe_version 1
emit artifact "$(basename "$artifact")"
emit artifact_sha256 "$(sha256_of "$artifact")"
emit artifact_size "$(size_of "$artifact")"
emit target "$triple"
emit probed_at_utc "$(date -u +%Y-%m-%dT%H:%M:%SZ)"

# --- compiler: exactly what `rustc -vV` reports, split into fixed keys ---------
vv=$(rustc -vV 2>/dev/null || true)
emit rustc_first_line "$(printf '%s\n' "$vv" | sed -n 1p | one_line)"
emit rustc_release "$(printf '%s\n' "$vv" | sed -n 's/^release: //p' | one_line)"
emit rustc_commit_hash "$(printf '%s\n' "$vv" | sed -n 's/^commit-hash: //p' | one_line)"
emit rustc_commit_date "$(printf '%s\n' "$vv" | sed -n 's/^commit-date: //p' | one_line)"
emit rustc_host "$(printf '%s\n' "$vv" | sed -n 's/^host: //p' | one_line)"
emit rustc_llvm "$(printf '%s\n' "$vv" | sed -n 's/^LLVM version: //p' | one_line)"
emit cargo_version "$(cargo -V 2>/dev/null | one_line)"
if command -v rustup >/dev/null 2>&1; then
  emit active_toolchain "$(rustup show active-toolchain 2>/dev/null | sed -n 1p | one_line)"
else
  emit active_toolchain "no rustup in this environment"
fi

# --- build configuration: allowlisted variable NAMES only ---------------------
for name in RUSTUP_TOOLCHAIN RUSTFLAGS CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS \
            CARGO_BUILD_TARGET CARGO_TARGET_DIR CARGO_INCREMENTAL RUSTC RUSTC_WRAPPER \
            RUSTC_WORKSPACE_WRAPPER RUSTDOCFLAGS CARGO_NET_OFFLINE RUSTC_BOOTSTRAP \
            CARGO_BUILD_RUSTC CARGO_BUILD_RUSTC_WRAPPER CARGO_BUILD_TARGET_DIR CARGO_HOST_RUSTFLAGS \
            CC CXX CFLAGS CXXFLAGS LDFLAGS MACOSX_DEPLOYMENT_TARGET IPHONEOS_DEPLOYMENT_TARGET; do
  if [ "${!name+set}" = set ]; then emit "env.$name" "$(printf '%s' "${!name}" | one_line)"
  else emit "env.$name" "<unset>"; fi
done
# Per-target flags/linker and per-profile settings are set under names that vary;
# list only names that match these two patterns, never anything else.
for name in $(compgen -e | grep -E '^(CARGO_TARGET_[A-Z0-9_]+_(RUSTFLAGS|LINKER)|CARGO_PROFILE_[A-Z0-9_]+)$' || true); do
  emit "env.$name" "$(printf '%s' "${!name}" | one_line)"
done

# --- cargo configuration files: every one cargo would read ---------------------
# Cargo reads .cargo/config(.toml) in the working directory and every parent, then
# CARGO_HOME. Each found file is recorded by path and checksum, with the names of
# the build-relevant keys it sets; values are not copied (a multi-line rustflags
# array cannot be filtered line by line, and other keys may hold credentials).
i=0
candidates=$(d=$(pwd -P); while :; do printf '%s\n%s\n' "$d/.cargo/config.toml" "$d/.cargo/config"; [ "$d" = / ] && break; d=$(dirname "$d"); done
             printf '%s\n%s\n' "${CARGO_HOME:-$HOME/.cargo}/config.toml" "${CARGO_HOME:-$HOME/.cargo}/config")
while IFS= read -r f; do
  [ -f "$f" ] || continue
  i=$((i + 1))
  keys=$(grep -o -E '^[[:space:]]*(rustflags|rustdocflags|target|target-dir|linker|rustc|rustc-wrapper|rustc-workspace-wrapper|build-std|incremental|lto|opt-level|codegen-units|strip|panic|overflow-checks|debug-assertions)[[:space:]]*=' "$f" 2>/dev/null | tr -d ' =' | sort -u | tr '\n' ',' | sed 's/,$//')
  emit "cargo_config.$i" "$(printf '%s' "$f" | home_to_tilde)|$(sha256_of "$f")|keys:${keys:-none}"
done <<EOF_CFG
$candidates
EOF_CFG
[ "$i" -eq 0 ] && emit "cargo_config.none" "no cargo config file found in the checked locations"

# --- the commit and the CI run, by fixed names ---------------------------------
commit=$(git rev-parse HEAD 2>/dev/null) || { echo "build-probe: git rev-parse HEAD failed" >&2; rm -f "$tmp"; exit 2; }
emit git_commit "$commit"
for name in GITHUB_RUN_ID GITHUB_RUN_ATTEMPT GITHUB_WORKFLOW GITHUB_JOB GITHUB_REF_NAME RUNNER_NAME RUNNER_OS RUNNER_ARCH; do
  if [ "${!name+set}" = set ]; then emit "github.$name" "$(printf '%s' "${!name}" | one_line)"; fi
done
emit uname "$(uname -sm | one_line)"

# --- the build image, when the build ran in one -------------------------------
[ -n "$builder_version" ] && emit builder_version "$(printf '%s' "$builder_version" | one_line)"
[ -n "$image_ref" ] && emit image_ref "$image_ref"
[ -n "$image_resolution" ] && emit image_resolution "$image_resolution"
[ -n "$image_id" ] && emit image_id "$image_id"
[ -n "$image_digest" ] && emit image_digest "$image_digest"

# --- the exact invocation: kept, and its executable bound to the artifact ------
# What is kept beside the record is a reduced copy: for each message only the
# fields the binder uses (reason; package_id; manifest_path; target name and
# kind; profile; features; fresh; executable; build-script cfgs; build-finished
# success), with the home directory written as ~. Build-script `env`, `out_dir`,
# file lists and linked paths are dropped. The original's checksum is recorded.
json_copy="$(dirname "$out")/$(basename "$artifact").cargo.jsonl"
command -v perl >/dev/null 2>&1 || { echo "build-probe: perl is needed to read the cargo JSON" >&2; rm -f "$tmp"; exit 2; }
H="${HOME:-}" perl -MJSON::PP -ne '
  my $m = eval { JSON::PP->new->decode($_) } or next;
  my %k = (reason => $m->{reason});
  for my $f (qw(package_id manifest_path profile features fresh executable cfgs success)) { $k{$f} = $m->{$f} if exists $m->{$f} }
  $k{target} = { name => $m->{target}{name}, kind => $m->{target}{kind} } if ref $m->{target} eq "HASH";
  my $j = JSON::PP->new->canonical->encode(\%k);
  if (length($ENV{H}) > 1) { $j =~ s/\Q$ENV{H}\E/~/g }
  print $j, "\n";
' "$cargo_json" > "$json_copy" || { echo "build-probe: could not reduce the cargo JSON" >&2; rm -f "$tmp"; exit 2; }
emit build.cargo_json "$(basename "$json_copy")"
emit build.cargo_json_sha256 "$(sha256_of "$json_copy")"
emit build.cargo_json_original_sha256 "$(sha256_of "$cargo_json")"
emit build.bin "$bin"
command -v perl >/dev/null 2>&1 || { echo "build-probe: perl is needed to read the cargo JSON" >&2; rm -f "$tmp"; exit 2; }
found=$(PROBE_BIN="$bin" perl -MJSON::PP -ne '
  my $m = eval { JSON::PP->new->decode($_) } or next;
  next unless ($m->{reason} // "") eq "compiler-artifact";
  my $t = $m->{target} or next;
  next unless $t->{name} eq $ARGV_BIN && grep({ $_ eq "bin" } @{$t->{kind}});
  next unless defined $m->{executable};
  print join("\t", $m->{executable}, $m->{manifest_path}, ($m->{fresh} ? "true" : "false")), "\n";
  BEGIN { $ARGV_BIN = $ENV{PROBE_BIN} }
' "$cargo_json" 2>/dev/null)
count=$(printf '%s' "$found" | grep -c . || true)
if [ "$count" -ne 1 ]; then
  echo "build-probe: expected one executable for bin $bin in the cargo JSON, found $count" >&2; rm -f "$tmp"; exit 2
fi
exe=$(printf '%s' "$found" | cut -f1); manifest=$(printf '%s' "$found" | cut -f2)
# The path exactly as cargo reported it, and each mapping applied, are recorded
# so that the binder can redo the mapping itself.
emit build.executable_cargo "$(printf '%s' "$exe" | home_to_tilde)"
mi=0
while IFS= read -r pair; do
  [ -n "$pair" ] || continue; mi=$((mi + 1))
  emit "build.path_map.$mi" "$(printf '%s' "$pair" | home_to_tilde)"
done <<EOF_MAP0
$map_prefix
EOF_MAP0
# Each --map-prefix FROM=TO rewrites a container path to the host path (repeatable).
while IFS= read -r pair; do
  [ -n "$pair" ] || continue
  from=${pair%%=*}; to=${pair#*=}
  case "$exe" in "$from"/*) exe="$to${exe#"$from"}" ;; esac
  case "$manifest" in "$from"/*) manifest="$to${manifest#"$from"}" ;; esac
done <<EOF_MAP
$map_prefix
EOF_MAP
[ -f "$exe" ] || { echo "build-probe: the executable cargo reported ($exe) is not there" >&2; rm -f "$tmp"; exit 2; }
emit build.executable "$(printf '%s' "$exe" | home_to_tilde)"
emit build.executable_sha256 "$(sha256_of "$exe")"
top=$(git rev-parse --show-toplevel 2>/dev/null) || { echo "build-probe: not in a git checkout" >&2; rm -f "$tmp"; exit 2; }
top_real=$(cd "$top" && pwd -P) || { echo "build-probe: cannot resolve the checkout" >&2; rm -f "$tmp"; exit 2; }
man_dir_real=$( cd "$(dirname "$manifest")" 2>/dev/null && pwd -P )
case "$man_dir_real/" in "$top_real"/*) emit build.manifest_in_checkout true ;; *) emit build.manifest_in_checkout false ;; esac
exe_dir_real=$( cd "$(dirname "$exe")" && pwd -P )
if [ -n "$target_dir" ]; then
  td_real=$( cd "$target_dir" 2>/dev/null && pwd -P ) || { echo "build-probe: target directory $target_dir not found" >&2; rm -f "$tmp"; exit 2; }
  case "$exe_dir_real/" in "$td_real"/*) emit build.executable_in_target_dir true ;; *) emit build.executable_in_target_dir false ;; esac
fi
host=$(printf '%s\n' "$vv" | sed -n 's/^host: //p')
# In the triple's directory whenever cargo was given --target (also when the
# triple is the host, as for the macOS arm64 build); otherwise a host build.
case "$exe_dir_real/" in
  */"$triple"/*) emit build.executable_in_triple_dir true ;;
  *) if [ "$triple" = "$host" ]; then emit build.executable_in_triple_dir host-build
     else emit build.executable_in_triple_dir false; fi ;;
esac
status=$(git status --porcelain --untracked-files=no 2>/dev/null) || { echo "build-probe: git status failed" >&2; rm -f "$tmp"; exit 2; }
emit git_tracked_changes "$(printf '%s' "$status" | grep -c . || true)"

mv "$tmp" "$out"
echo "build-probe: wrote $out"
