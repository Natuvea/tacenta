#!/usr/bin/env bash
# Use the Swift package the way an app outside this repository does: a new
# project names the package by its address and version, and builds and runs.
#
#   tooling/outside/swift.sh <version>
#
# It reads what bindings/swift/make-package.sh wrote. SwiftPM downloads a
# framework over https only, so nothing is downloaded here: the zip is put in a
# fresh SwiftPM cache under the address the package names, and SwiftPM checks it
# against the package's checksum as it does after a download. The one thing
# this does not show is the download itself.
set -euo pipefail
dist="$(cd "$(dirname "$0")/../../bindings/swift/dist" && pwd)"
version=${1:?the version}
zip=${TACENTA_OUTSIDE_ZIP:-$dist/TacentaFFI.xcframework.zip}

if grep -rnE 'softwareAccountSigner|WithoutPhone' "$dist/package/Sources"; then
  echo "outside swift: the calls above are for tests only" >&2; exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R "$dist/package" "$work/tacenta-swift"
(
  cd "$work/tacenta-swift"
  git init -q
  git add -A
  git -c user.name=outside -c user.email=outside@example.invalid -c commit.gpgsign=false commit -q --no-verify -m "$version"
  git -c tag.gpgsign=false tag "$version"
)
url=$(sed -n 's/^ *url: "\(.*\)",$/\1/p' "$work/tacenta-swift/Package.swift")
case "$url" in https://*/"$version"/*.zip) ;; *) echo "outside swift: the package names no zip for $version" >&2; exit 1 ;; esac
mkdir -p "$work/cache/artifacts" "$work/app/Sources/app"
cp "$zip" "$work/cache/artifacts/$(sed 's/[^A-Za-z0-9]/_/g' <<<"$url")"

cat > "$work/app/Package.swift" <<SWIFT
// swift-tools-version:5.9
import PackageDescription
let package = Package(
    name: "app",
    platforms: [.macOS(.v12)],
    dependencies: [.package(url: "file://$work/tacenta-swift", exact: "$version")],
    targets: [.executableTarget(name: "app", dependencies: [.product(name: "Tacenta", package: "tacenta-swift")])]
)
SWIFT
cat > "$work/app/Sources/app/main.swift" <<'SWIFT'
import Tacenta

// Nothing answers on this port, so the native library is reached and says so.
do {
    _ = try await Tenant.connect(apiKey: "tct_" + String(repeating: "0", count: 64), server: "127.0.0.1:1")
    fatalError("connected to a server that is not there")
} catch let ClientError.Discovery(reason) {
    print("outside swift: the program ran (\(reason))")
}
SWIFT
cd "$work/app"
swift run --quiet --cache-path "$work/cache" app
