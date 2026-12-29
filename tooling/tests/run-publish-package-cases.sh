#!/usr/bin/env bash
# Hold publish-package.sh to uploading only what it should.
#
#   bash tooling/tests/run-publish-package-cases.sh
#
# A scratch repository with stand-ins for the builds and for npm, curl and gh,
# each of which writes down that it was called and refuses a wrong file or
# address. git is the real one: the Swift package's repository is on the disk,
# and any change to it that no upload announced is counted too. A build alone
# uploads nothing; the control uploads once; and each thing that must stop an
# upload is planted one at a time.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
repo="$work/repo" calls="$work/calls"
export CALLS="$calls"
failed=0

mkdir -p "$repo"/{tooling/outside,sdk/typescript,bindings/swift,bindings/android/lib} "$work/bin"
cd "$repo"
cp "$root/tooling/publish-package.sh" "$root/tooling/check-versions.sh" "$root/tooling/plain-paths.sh" tooling/
printf '[workspace.package]\nversion = "1.2.3"\n' > Cargo.toml
echo '{ "version": "1.2.3" }' | tee sdk/typescript/package.json > sdk/typescript/package-lock.json
echo 'version = "1.2.3"' > bindings/android/lib/build.gradle.kts
printf '## v1.2.3 (2026-01-01)\n' > CHANGELOG.md
printf 'target/\nbuild/\ndist/\nwasm/\n' > .gitignore
for s in npm android swift; do echo "echo outside-$s >> \"\$CALLS\"" > "tooling/outside/$s.sh"; done
seen='[ -z "${TACENTA_SIGNING_KEY:-}${TACENTA_SIGNING_PASSPHRASE:-}" ] || echo "KEY SEEN BY THE BUILD" >> "$CALLS"'
echo "$seen" | tee -a tooling/outside/*.sh > bindings/android/build-aar.sh
echo "$seen" > bindings/swift/build-xcframework.sh
{ echo "$seen"; echo '[ -z "${TEST_SIGNER:-}" ]'; } > tooling/check-no-test-signer.sh
echo '[ -z "${RUSTC_BOOTSTRAP:-}" ] || echo "BOOTSTRAP SEEN BY THE BUILD" >> "$CALLS"' >> bindings/swift/build-xcframework.sh
echo 'echo build >> "$CALLS"' >> bindings/android/build-aar.sh
echo 'echo build >> "$CALLS"; mkdir -p bindings/swift/dist/package; echo zip > bindings/swift/dist/TacentaFFI.xcframework.zip' >> bindings/swift/build-xcframework.sh
echo 'echo "// Made by bindings/swift/make-package.sh" > bindings/swift/dist/package/Package.swift' > bindings/swift/make-package.sh
cat > bindings/android/gradlew <<'S'
#!/usr/bin/env bash
d=lib/build/maven/com/tacenta/tacenta-android/1.2.3; mkdir -p "$d"
echo x > "$d/../maven-metadata.xml"
for f in a.aar a.jar a.pom a.module; do echo x > "$d/$f"; [ -n "${UNSIGNED:-}" ] || echo s > "$d/$f.asc"; done
[ -z "${MAVEN_CENTRAL_TOKEN:-}" ] || echo "TOKEN SEEN BY THE BUILD" >> "$CALLS"
[ "${TACENTA_SIGNING_KEY:-} ${TACENTA_SIGNING_PASSPHRASE:-}" = "key phrase" ] || exit 1
S
cat > "$work/bin/npm" <<'S'
#!/usr/bin/env bash
case "$1" in
  pack) # as npm does: no scripts, no build, unless the command line says so
    case " $* " in *" --ignore-scripts=false "*) ;; *) [ -z "${npm_config_ignore_scripts:-}" ] || skip=1 ;; esac
    [ "${CARGO_TARGET_DIR:-}" != /elsewhere ] || echo "BUILT ELSEWHERE" >> "$CALLS"
    [ "${@: -2:1}" = --pack-destination ] || exit 1
    echo build >> "$CALLS"
    if [ -z "${skip:-}" ]; then mkdir -p wasm; echo "${BUILT_FROM:-/cargo}/lib.rs" > wasm/tacenta_bg.wasm; fi
    [ ! -e dist/old ] && [ -e wasm/tacenta_bg.wasm ] || echo "OLD BUILD PACKED" >> "$CALLS"
    echo tgz > "${@: -1}/tacenta-sdk-1.2.3.tgz" ;;
  run) [ "$2" = test:shipped ] && echo shipped >> "$CALLS" ;;
  publish) case " $* " in
      *" --dry-run=false --registry=https://registry.npmjs.org/ --@tacenta:registry=https://registry.npmjs.org/ "*) ;;
      *) echo "to a registry not named" >&2; exit 1 ;; esac
    [ "$(cat "$2")" = tgz ] || { echo "a wrong file" >&2; exit 1; }
    echo "UPLOAD npm" >> "$CALLS" ;;
esac
S
cat > "$work/bin/curl" <<'S'
#!/usr/bin/env bash
[ "$(cat)" = "Authorization: Bearer dXNlcjp0b2tlbg==" ] || { echo "a wrong header" >&2; exit 1; }
case "$*" in *dXNlcj* | *AUTOMATIC*) echo "a token or AUTOMATIC on the command line" >&2; exit 1 ;; esac
case "$*" in *" bundle=@"*/target/packages/android/tacenta-android-1.2.3.zip\ https://central.sonatype.com/*"?publishingType=USER_MANAGED&"*) ;;
  *) echo "a wrong file or address" >&2; exit 1 ;; esac
echo "UPLOAD curl" >> "$CALLS"
S
cat > "$work/bin/gh" <<'S'
#!/usr/bin/env bash
# gh release create <version> <file> --repo <address> --target <commit> ...
[ "$2" = create ] && [ "$(cat "$4")" = zip ] && [ "$5 $6 $7" = "--repo https://github.com/example/swift --target" ] \
  || { echo "a wrong gh command" >&2; exit 1; }
[ -z "${GH_FAILS:-}" ] || { echo "HTTP 502" >&2; exit 1; }
[ -n "${NO_TAG:-}" ] || git -C "$SWIFT_REPO" tag "$3" "${TAG_ELSEWHERE:-$8}"
echo "UPLOAD gh" >> "$CALLS"
S
cat > "$work/bin/rustc" <<'S'
#!/usr/bin/env bash
echo "release: ${FAKE_RUST:-1.100.0}"
S
chmod +x "$work"/bin/* bindings/android/gradlew
export PATH="$work/bin:$PATH"
git init -q -b main
git config user.name Control; git config user.email control@example.invalid
git add -A; git commit -q -m base; git tag v1.2.3

# The Swift package's repository, on the disk in place of github.com.
git init -q --bare -b main "$work/swift.git"
export SWIFT_REPO="$work/swift.git"
export GIT_CONFIG_COUNT=3 GIT_CONFIG_KEY_0="url.file://$work/swift.git.insteadOf" \
  GIT_CONFIG_VALUE_0=https://github.com/example/swift.git \
  GIT_CONFIG_KEY_1=user.name GIT_CONFIG_VALUE_1=Control \
  GIT_CONFIG_KEY_2=user.email GIT_CONFIG_VALUE_2=control@example.invalid
export TACENTA_SIGNING_KEY=key TACENTA_SIGNING_PASSPHRASE=phrase MAVEN_CENTRAL_USERNAME=user MAVEN_CENTRAL_TOKEN=token \
  TACENTA_SWIFT_PACKAGE_URL=https://github.com/example/swift

# run <name> <exit: 0|1> <text it must say> <uploads> <program and arguments...>
run() {
  local name=$1 want=$2 needle=$3 uploads=$4 rc=0 out got refs
  shift 4
  : > "$calls"
  refs=$(git -C "$SWIFT_REPO" for-each-ref)
  out=$("$@" 2>&1) || rc=$?
  got=$(grep -c '^UPLOAD' "$calls" || true)
  # A push that no upload announced is one, unless the case says who pushed.
  if [ "$got" = 0 ] && [ -z "${THEIRS:-}" ] && [ "$(git -C "$SWIFT_REPO" for-each-ref)" != "$refs" ]; then
    got="a git push"
  fi
  if [ "$((rc != 0))" != "$want" ] || [ "$got" != "$uploads" ] || ! grep -qF -- "$needle" <<<"$out" \
    || grep -E 'SEEN|ELSEWHERE|OLD BUILD' "$calls" >&2; then
    echo "WRONG  $name (exit $rc, uploads $got)" >&2
    printf '%s\n' "$out" >&2
    failed=1
  else
    echo "ok     $name"
  fi
}
P=(bash tooling/publish-package.sh)

untag() { git -C "$SWIFT_REPO" tag -d 1.2.3 >/dev/null 2>&1 || true; }
for p in npm android swift; do
  run "$p: a build uploads nothing" 0 "NOT uploaded" 0 "${P[@]}" "$p" 1.2.3
  grep -q "outside-$p" "$calls" || { echo "WRONG  $p was not tried from outside" >&2; failed=1; }
  run "$p: the control uploads once" 0 "$p 1.2.3 uploaded" 1 "${P[@]}" "$p" 1.2.3 --upload
  run "$p: no version" 1 "usage" 0 "${P[@]}" "$p"
  run "$p: another version" 1 "this tree is 1.2.3" 0 "${P[@]}" "$p" 1.2.4 --upload
  run "$p: a build that signs with a test key" 1 "" 0 env TEST_SIGNER=1 "${P[@]}" "$p" 1.2.3 --upload
  run "$p: a nightly compiler" 1 "not a stable one" 0 env FAKE_RUST=1.101.0-nightly "${P[@]}" "$p" 1.2.3 --upload
  echo x > stray
  run "$p: a tree with changes" 1 "not committed" 0 "${P[@]}" "$p" 1.2.3 --upload
  rm stray
  git commit -q --allow-empty -m later
  run "$p: a commit after the tag" 1 "not the tag" 0 "${P[@]}" "$p" 1.2.3 --upload
  git reset -q --hard v1.2.3
done
git -C "$work/swift.git" log -1 --format=%B | grep -q '^Signed-off-by: ' \
  || { echo "WRONG  the Swift package's commit is not signed off" >&2; failed=1; }
run "an unknown package" 1 usage 0 "${P[@]}" cargo 1.2.3 --upload
run "an unknown word" 1 usage 0 "${P[@]}" npm 1.2.3 upload
run "android: no signing key" 1 "TACENTA_SIGNING_KEY" 0 env -u TACENTA_SIGNING_KEY "${P[@]}" android 1.2.3 --upload
run "android: a file not signed" 1 "is not signed" 0 env UNSIGNED=1 "${P[@]}" android 1.2.3 --upload
run "android: no user name" 1 "MAVEN_CENTRAL" 0 env -u MAVEN_CENTRAL_USERNAME "${P[@]}" android 1.2.3 --upload
! unzip -l target/packages/android/tacenta-android-1.2.3.zip | grep -q maven-metadata \
  || { echo "WRONG  the zip carries maven-metadata.xml" >&2; failed=1; }
run "android: no token" 1 "MAVEN_CENTRAL" 0 env -u MAVEN_CENTRAL_TOKEN "${P[@]}" android 1.2.3 --upload
run "swift: no address" 1 "TACENTA_SWIFT_PACKAGE_URL" 0 env -u TACENTA_SWIFT_PACKAGE_URL "${P[@]}" swift 1.2.3
run "swift: an address that is not github.com" 1 "not a repository on github.com" 0 \
  env TACENTA_SWIFT_PACKAGE_URL="$SWIFT_REPO" "${P[@]}" swift 1.2.3 --upload
run "swift: the version is there already" 1 "already has a version" 0 "${P[@]}" swift 1.2.3 --upload
untag
THEIRS=1 run "swift: the release fails after the push" 1 "run the same command again" 0 env GH_FAILS=1 "${P[@]}" swift 1.2.3 --upload
run "swift: the same command again" 0 "swift 1.2.3 uploaded" 1 "${P[@]}" swift 1.2.3 --upload
untag
run "swift: a tag that cannot be read" 1 "Delete nothing" 1 env NO_TAG=1 "${P[@]}" swift 1.2.3 --upload
run "swift: a tag that is not the commit pushed" 1 "nobody can install" 1 \
  env TAG_ELSEWHERE="$(git -C "$SWIFT_REPO" rev-parse main)" "${P[@]}" swift 1.2.3 --upload
mkdir -p sdk/typescript/dist; echo old > sdk/typescript/dist/old
run "npm: the shipped files are tested" 0 "NOT uploaded" 0 "${P[@]}" npm 1.2.3
grep -q shipped "$calls" || { echo "WRONG  the shipped npm files were not tested" >&2; failed=1; }
run "swift: a compiler told to allow nightly code" 0 "NOT uploaded" 0 env RUSTC_BOOTSTRAP=1 "${P[@]}" swift 1.2.3
echo x > stray; git config status.showUntrackedFiles no
run "npm: a stray file that git is told to hide" 1 "not committed" 0 "${P[@]}" npm 1.2.3 --upload
rm stray; git config --unset status.showUntrackedFiles
mkdir -p sdk/typescript/dist; echo old > sdk/typescript/dist/old
run "npm: set to run no scripts, over an old build" 0 "NOT uploaded" 0 env npm_config_ignore_scripts=true "${P[@]}" npm 1.2.3
run "npm: cargo told to build elsewhere" 0 "NOT uploaded" 0 env CARGO_TARGET_DIR=/elsewhere "${P[@]}" npm 1.2.3

# The Swift package's repository: a new one is taken, and so is the package's
# own (the control above made it, and it is uploaded to again); another
# project's is refused before the build, and nothing in it changes.
holds() { # what the repository holds, and nothing else
  untag
  rm -rf "$work/other"; git init -q -b main "$work/other"
  for f in "$@"; do mkdir -p "$work/other/$(dirname "$f")"; echo x > "$work/other/$f"; done
  git -C "$work/other" add -A; git -C "$work/other" commit -q -m "other work"
  git -C "$work/other" push -q -f "$work/swift.git" main
}
untag
run "swift: the package's own repository again" 0 "swift 1.2.3 uploaded" 1 "${P[@]}" swift 1.2.3 --upload
holds README.md LICENSE .gitignore
run "swift: a new repository" 0 "swift 1.2.3 uploaded" 1 "${P[@]}" swift 1.2.3 --upload
for f in crates/x/lib.rs Package.swift docs/README.md; do
  holds README.md "$f"
  before=$(git -C "$work/swift.git" rev-parse main)
  run "swift: a repository that holds $f" 1 "holds other work" 0 "${P[@]}" swift 1.2.3 --upload
  [ "$(git -C "$work/swift.git" rev-parse main)" = "$before" ] && ! grep -q build "$calls" \
    || { echo "WRONG  the other project was changed, or refused only after the build" >&2; failed=1; }
done
# The package's own repository, which a person has changed since.
for f in SECURITY.md Sources/Tacenta/Mine.swift README.md; do
  holds README.md
  run "swift: a new repository, before a change by hand" 0 "swift 1.2.3 uploaded" 1 "${P[@]}" swift 1.2.3 --upload
  untag
  rm -rf "$work/mine"; git clone -q "$SWIFT_REPO" "$work/mine"
  mkdir -p "$work/mine/$(dirname "$f")"; echo x >> "$work/mine/$f"
  git -C "$work/mine" add -A; git -C "$work/mine" commit -q -m "mine"; git -C "$work/mine" push -q origin main
  run "swift: $f changed by hand" 1 "changed by hand" 0 "${P[@]}" swift 1.2.3 --upload
  git -C "$work/mine" revert --no-edit HEAD >/dev/null; git -C "$work/mine" push -q origin main
  run "swift: $f changed by hand and undone" 0 "swift 1.2.3 uploaded" 1 "${P[@]}" swift 1.2.3 --upload
done
# A file the last version had and this one does not goes.
holds README.md
mkdir -p "$work/other/Sources/Tacenta"; echo old > "$work/other/Sources/Tacenta/Old.swift"
echo "// Made by bindings/swift/make-package.sh" > "$work/other/Package.swift"
git -C "$work/other" add -A; git -C "$work/other" commit -q -m "Tacenta 1.2.2"; git -C "$work/other" push -q "$SWIFT_REPO" main
run "swift: over an earlier version" 0 "swift 1.2.3 uploaded" 1 "${P[@]}" swift 1.2.3 --upload
[ "$(git -C "$SWIFT_REPO" ls-tree -r --name-only main)" = Package.swift ] \
  || { echo "WRONG  a file of the earlier version stayed" >&2; failed=1; }
# It came to hold other work while the package was being built.
holds README.md
cp bindings/swift/build-xcframework.sh "$work/build"
echo 'git -C "$OTHER" commit -q --allow-empty -m x; echo x > "$OTHER/new.rs"; git -C "$OTHER" add -A; git -C "$OTHER" commit -q -m new; git -C "$OTHER" push -q "$SWIFT" main' >> bindings/swift/build-xcframework.sh
git commit -q -am "a slow build"; git tag -f v1.2.3 >/dev/null
THEIRS=1 run "swift: other work that came during the build" 1 "holds other work" 0 \
  env OTHER="$work/other" SWIFT="$work/swift.git" "${P[@]}" swift 1.2.3 --upload
cp "$work/build" bindings/swift/build-xcframework.sh
# A build that changes a tracked file.
cp bindings/android/build-aar.sh "$work/build"
echo 'echo changed >> CHANGELOG.md' >> bindings/android/build-aar.sh
git commit -q -am "a build that writes"; git tag -f v1.2.3 >/dev/null
run "android: a build that changes the tree" 1 "not committed" 0 "${P[@]}" android 1.2.3 --upload
git checkout -q CHANGELOG.md; cp "$work/build" bindings/android/build-aar.sh

echo '{ "version": "1.2.3", "private": true }' > sdk/typescript/package.json
git commit -q -am private; git tag -f v1.2.3 >/dev/null
run "npm: still private" 1 "private" 0 "${P[@]}" npm 1.2.3 --upload
run "npm: a file naming the builder's home folder" 1 "names the home folder" 0 \
  env BUILT_FROM="$HOME/.cargo" "${P[@]}" npm 1.2.3
git rm -q CHANGELOG.md; git commit -q -m "no changelog"; git tag -f v1.2.3 >/dev/null
run "no changelog section" 1 "CHANGELOG.md has no" 0 "${P[@]}" android 1.2.3 --upload

# A person starts it: nothing under .github/workflows may.
if grep -rn 'publish-package\.sh' "$root/.github/workflows" | grep -v 'run-publish-package-cases'; then
  echo "WRONG  a workflow runs publish-package.sh" >&2; failed=1
fi
[ "$failed" = 0 ] || exit 1
echo "publish-package cases: every case as expected"
