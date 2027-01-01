#!/usr/bin/env bash
# Build, check and, only when told to, upload one SDK package. A person starts
# it by hand. No workflow runs it, and the server's deploy does not touch it.
#
#   tooling/publish-package.sh npm|android|swift <version>            build and check
#   tooling/publish-package.sh npm|android|swift <version> --upload   and upload
#
# The version must be the one this tree carries. Without --upload nothing
# leaves this computer. With it, the tree must be clean and at the tag
# v<version>, because an uploaded version can never be replaced.
#
# What an upload needs:
#   npm      `npm login` as a member of @tacenta
#   android  TACENTA_SIGNING_KEY and TACENTA_SIGNING_PASSPHRASE (the GPG key),
#            MAVEN_CENTRAL_USERNAME and MAVEN_CENTRAL_TOKEN (a user token). It
#            uploads for checking; the last button is on central.sonatype.com
#   swift    TACENTA_SWIFT_PACKAGE_URL, the package's own repository on GitHub
#            (a build needs it too), and `gh auth login` with write access to it
#
# The Rust crate is not uploaded anywhere: it is used from the git repository.
set -euo pipefail
cd "$(dirname "$0")/.."

refuse() { echo "publish-package: $*" >&2; exit 1; }

# The signing key and the upload's token are kept from every program started
# here. Only the step that signs is given the key, and only curl the token.
central_user=${MAVEN_CENTRAL_USERNAME:-} central_token=${MAVEN_CENTRAL_TOKEN:-}
signing_key=${TACENTA_SIGNING_KEY:-} signing_passphrase=${TACENTA_SIGNING_PASSPHRASE:-}
unset MAVEN_CENTRAL_USERNAME MAVEN_CENTRAL_TOKEN TACENTA_SIGNING_KEY TACENTA_SIGNING_PASSPHRASE

usage="usage: publish-package.sh npm|android|swift <version> [--upload]"
[ $# -ge 2 ] && [ $# -le 3 ] || refuse "$usage"
package=$1 version=$2 upload=no
case "$package" in npm | android | swift) ;; *) refuse "$usage" ;; esac
case "${3:-}" in "") ;; --upload) upload=yes ;; *) refuse "$usage" ;; esac

# The version, typed by hand, is the tree's.
bash tooling/check-versions.sh
tree=$(sed -n '/^\[workspace.package\]/,/^\[/p' Cargo.toml | sed -n 's/^version = "\(.*\)"/\1/p')
[ "$version" = "$tree" ] || refuse "you asked for $version, and this tree is $tree"

# Shipped code is built with a stable compiler only: on a nightly one a
# dependency turns on code that is not meant to ship (.cargo/audit.toml).
unset RUSTC_BOOTSTRAP
release=$(rustc -vV | sed -n 's/^release: //p')
[[ "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] \
  || refuse "the Rust compiler is ${release:-unknown}, not a stable one; set RUSTUP_TOOLCHAIN"

bash tooling/check-no-test-signer.sh

address=${TACENTA_SWIFT_PACKAGE_URL:-}
address=${address%/}; address=${address%.git}
[ "$package" != swift ] || [ -n "$address" ] || refuse "set TACENTA_SWIFT_PACKAGE_URL to the package's repository"

at_the_tag() {
  [ -z "$(git status --porcelain --untracked-files=all)" ] || refuse "the tree has changes that are not committed"
  [ "$(git rev-parse -q --verify "refs/tags/v$version^{commit}")" = "$(git rev-parse HEAD)" ] \
    || refuse "this commit is not the tag v$version"
}
# A fresh copy of the Swift package's repository, in $work/repo. The upload
# replaces everything in it, so it must be a new one (a README, a licence, a
# .gitignore), or be as the last upload left it: never another project's, nor
# one a person has changed since. A version that is there already is refused, also
# one whose release was deleted: GitHub would keep its tag on the old commit.
package_repository() {
  local other
  rm -rf "$work/repo"
  git clone -q "$address.git" "$work/repo"
  ! git -C "$work/repo" rev-parse -q --verify "refs/tags/$version" >/dev/null \
    || refuse "$address already has a version $version"
  if grep -qs 'Made by bindings/swift/make-package\.sh' "$work/repo/Package.swift"; then
    # The files of the last upload's commit, against those there now.
    other=$(git -C "$work/repo" log --format='%T %s' | grep -m1 -E '^[0-9a-f]+ Tacenta [0-9][^ ]*$' | cut -d' ' -f1 || true)
    [ "$other" != "$(git -C "$work/repo" rev-parse 'HEAD^{tree}')" ] || return 0
    refuse "$address was changed by hand since the last upload, which this one would undo: $(git -C "$work/repo" log -1 --format=%s). Make the change in this repository, and undo it there"
  fi
  other=$(git -C "$work/repo" ls-files | grep -vxE 'README(\.md)?|LICEN[CS]E(\.md|\.txt)?|\.gitignore' || true)
  [ -z "$other" ] || refuse "$address holds other work, which the upload would replace: ${other%%$'\n'*}"
}
# Before a long build, not after it.
if [ "$upload" = yes ]; then
  bash tooling/check-versions.sh --tag "v$version"
  at_the_tag
  case "$package" in
    npm)
      ! grep -q '"private": *true' sdk/typescript/package.json \
        || refuse 'sdk/typescript/package.json still says "private": true' ;;
    android)
      [ -n "$signing_key" ] || refuse "TACENTA_SIGNING_KEY is not set"
      [ -n "$central_user" ] && [ -n "$central_token" ] \
        || refuse "MAVEN_CENTRAL_USERNAME and MAVEN_CENTRAL_TOKEN are not both set" ;;
    swift)
      case "$address" in https://github.com/*/*) ;; *) refuse "$address is not a repository on github.com" ;; esac
      work=$(mktemp -d)
      trap 'rm -rf "$work"' EXIT
      package_repository
      # Asks for the name on the commit and for the sign-in, and sends nothing.
      # With a commit of its own, as a new repository has none to push.
      probe=$(git -C "$work/repo" commit-tree -m probe "$(git -C "$work/repo" hash-object -w -t tree /dev/null)") \
        || refuse "git has no name for the commit: set GIT_AUTHOR_NAME, GIT_AUTHOR_EMAIL, GIT_COMMITTER_NAME and GIT_COMMITTER_EMAIL"
      git -C "$work/repo" push -q --dry-run origin "$probe:refs/heads/probe" \
        || refuse "git cannot push to $address from a folder outside this one" ;;
  esac
fi

out="$PWD/target/packages/$package"
rm -rf "$out"
mkdir -p "$out"
case "$package" in
  npm)
    . tooling/plain-paths.sh
    # `prepack` builds the module: never pack an old one, also where npm is
    # set to run no scripts.
    rm -rf sdk/typescript/wasm sdk/typescript/dist
    (cd sdk/typescript && npm ci --no-audit --no-fund \
      && npm pack --ignore-scripts=false --pack-destination "$out" && npm run test:shipped)
    file="$out/tacenta-sdk-$version.tgz"
    refuse_home_paths sdk/typescript/wasm/tacenta_bg.wasm
    bash tooling/outside/npm.sh "$file"
    ;;
  android)
    bash bindings/android/build-aar.sh
    maven=bindings/android/lib/build/maven
    rm -rf "$maven"
    (cd bindings/android && TACENTA_SIGNING_KEY="$signing_key" TACENTA_SIGNING_PASSPHRASE="$signing_passphrase" \
      ./gradlew --quiet :lib:publishReleasePublicationToFolderRepository)
    bash tooling/outside/android.sh "$maven" "$version"
    file="$out/tacenta-android-$version.zip"
    # The list of versions is Maven Central's own to write.
    (cd "$maven" && zip -q -r "$file" com -x '*/maven-metadata.xml*')
    ;;
  swift)
    bash bindings/swift/build-xcframework.sh
    TACENTA_SWIFT_PACKAGE_URL="$address" bash bindings/swift/make-package.sh "$version"
    bash tooling/outside/swift.sh "$version"
    cp -R bindings/swift/dist/package "$out/package"
    file="$out/TacentaFFI.xcframework.zip"
    cp bindings/swift/dist/TacentaFFI.xcframework.zip "$file"
    ;;
esac
[ -f "$file" ] || refuse "the build wrote no $file"

if [ "$upload" = no ]; then
  echo "publish-package: built and checked, NOT uploaded: $file"
  exit 0
fi

# The build changed nothing that is tracked, so the tag is what was built.
at_the_tag
case "$package" in
  npm)
    npm publish "$file" --access public --dry-run=false \
      --registry=https://registry.npmjs.org/ --@tacenta:registry=https://registry.npmjs.org/
    ;;
  android)
    for f in "$maven/com/tacenta/tacenta-android/$version"/*.{aar,jar,pom,module}; do
      [ -s "$f.asc" ] || refuse "$f is not signed"
    done
    # USER_MANAGED: Maven Central checks the files, then waits for a person.
    # The token goes in through a pipe, where other programs cannot read it.
    printf 'Authorization: Bearer %s' "$(printf '%s:%s' "$central_user" "$central_token" | base64 | tr -d '\n')" \
      | curl --fail-with-body -sS -H @- --form "bundle=@$file" \
        "https://central.sonatype.com/api/v1/publisher/upload?publishingType=USER_MANAGED&name=tacenta-android-$version"
    echo
    echo "publish-package: now press Publish at https://central.sonatype.com/publishing/deployments"
    ;;
  swift)
    package_repository
    (
      cd "$work/repo"
      git rm -r -q --ignore-unmatch .
      cp -R "$out/package/." .
      git add -A
      git commit -q -s --allow-empty -m "Tacenta $version"
      git push -q origin HEAD
    )
    # GitHub makes the tag when the release, zip included, is complete.
    pushed=$(git -C "$work/repo" rev-parse HEAD)
    gh release create "$version" "$file" --repo "$address" \
      --target "$pushed" --title "$version" --notes "Tacenta for Swift $version" \
      || refuse "the code is in $address, but the release was not made. If $address/releases does not show it, run the same command again"
    tagged=$(git ls-remote "$address.git" "refs/tags/$version" | cut -f1) || tagged=
    [ -n "$tagged" ] || refuse "the release was made, but its tag could not be read. Delete nothing; look whether the tag $version is at $pushed"
    [ "$tagged" = "$pushed" ] || refuse "the tag $version is at $tagged, not at $pushed, which was just pushed: nobody can install this release"
    ;;
esac
echo "publish-package: $package $version uploaded"
