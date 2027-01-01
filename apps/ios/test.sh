#!/usr/bin/env bash
# Tries what the app keeps, finds and shows, on the Mac: no phone or
# simulator. The model needs the SDK's Swift package, built first with
# bindings/swift/build-xcframework.sh.
set -euo pipefail
cd "$(dirname "$0")"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
swiftc -o "$out/store-test" TacentaChat/Store.swift TacentaChat/Find.swift TacentaChat/Photo.swift StoreTest.swift
"$out/store-test"
cp ../policy.json "$out"
swiftc -parse-as-library -o "$out/policy-test" TacentaChat/Policy.swift PolicyTest.swift
"$out/policy-test" ../policy-cases.json

dist=../../bindings/swift/dist
ffi="$dist/TacentaFFI.xcframework/macos-arm64"
[ -f "$ffi/libtacenta_ffi.a" ] || { echo "The model was not tried: run bindings/swift/build-xcframework.sh first." >&2; exit 1; }
c=(-Xcc -fmodule-map-file="$ffi/Headers/module.modulemap" -I "$ffi/Headers" -I "$out")
module() { # name, sources
  local name=$1; shift
  swiftc -parse-as-library -module-name "$name" -emit-module -emit-module-path "$out/$name.swiftmodule" \
    -emit-library -static -o "$out/lib$name.a" "${c[@]}" "$@"
}
module Tacenta "$dist"/Sources/Tacenta/*.swift
module UIKit testing/UIKit.swift
module UserNotifications testing/UserNotifications.swift
swiftc -parse-as-library -o "$out/model-test" "${c[@]}" \
  TacentaChat/{AppModel,DevSigner,Find,Organisation,Photo,Policy,Store}.swift ModelTest.swift \
  "$out/libTacenta.a" "$out/libUIKit.a" "$out/libUserNotifications.a" "$ffi/libtacenta_ffi.a" \
  -framework Security -framework LocalAuthentication -framework SystemConfiguration -lc++ -lresolv
mkdir "$out/home"
# The Mac keeps settings by the program's name, whatever its home is.
trap 'rm -rf "$out"; defaults delete model-test 2>/dev/null || true; rm -f ~/Library/Preferences/model-test.plist' EXIT
CFFIXED_USER_HOME="$out/home" TEST_HOME="$out/home" "$out/model-test"
