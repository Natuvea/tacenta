#!/usr/bin/env bash
# Make the Swift package an app installs from a web address, in
# bindings/swift/dist/package: Package.swift, which names the hosted
# framework zip and its checksum, the Swift source, and the notices.
#
#   TACENTA_SWIFT_PACKAGE_URL=https://github.com/<owner>/<name> \
#     bindings/swift/make-package.sh <version>
#
# TACENTA_SWIFT_PACKAGE_URL is the one setting: the repository the package
# lives in. The zip is expected as a file of that repository's release named
# <version>. Run build-xcframework.sh first. This uploads nothing.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

version=${1:?the version, such as 1.2.3}
address=${TACENTA_SWIFT_PACKAGE_URL:?the address of the package repository}
address=${address%/}; address=${address%.git}
case "$address" in https://*) ;; *) echo "make-package: the address must start with https://" >&2; exit 1 ;; esac
[[ "$address$version" =~ ^[A-Za-z0-9:/._-]+$ ]] || { echo "make-package: an odd address or version" >&2; exit 1; }

dist=bindings/swift/dist
zip=$dist/TacentaFFI.xcframework.zip
[ -f "$zip" ] || { echo "make-package: run bindings/swift/build-xcframework.sh first" >&2; exit 1; }
# In dist, since Swift 6.4 leaves a .build folder where it is asked.
checksum=$(cd "$dist" && swift package compute-checksum "${zip##*/}")

out=$dist/package
rm -rf "$out"
mkdir -p "$out/Sources"
cp -R "$dist/Sources/Tacenta" "$out/Sources/Tacenta"
cp LICENSE NOTICE THIRD_PARTY_NOTICES tooling/notices/MPL-SOURCE-OFFER.txt "$out/"
cat > "$out/Package.swift" <<SWIFT
// swift-tools-version:5.9
import PackageDescription

// The Tacenta Swift SDK, version $version. Made by bindings/swift/make-package.sh
// in https://github.com/Natuvea/tacenta; change it there.
let package = Package(
    name: "Tacenta",
    platforms: [.macOS(.v12), .iOS(.v15)],
    products: [.library(name: "Tacenta", targets: ["Tacenta"])],
    targets: [
        .binaryTarget(
            name: "TacentaFFI",
            url: "$address/releases/download/$version/TacentaFFI.xcframework.zip",
            checksum: "$checksum"
        ),
        .target(name: "Tacenta", dependencies: ["TacentaFFI"]),
    ]
)
SWIFT
cat > "$out/README.md" <<MD
# Tacenta for Swift

End-to-end encrypted messaging for your iPhone and Mac app.

\`\`\`swift
.package(url: "$address", from: "$version")
\`\`\`

How to use it, and its source:
[Natuvea/tacenta](https://github.com/Natuvea/tacenta/tree/main/bindings/swift).
MD
echo "make-package: $out, for $address at $version (checksum $checksum)"
