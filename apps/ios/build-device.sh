#!/usr/bin/env bash
# Build, sign and install the app on a connected iPhone without xcodebuild:
# swiftc for the SDK and the app, codesign with the team's development
# profile, devicectl to install. A fallback for when Xcode's build service
# is unavailable; the Xcode project (xcodegen) is the normal route.
#
# Usage: TEAM=<team id> PROFILE=<path to .mobileprovision> DEVICE=<id> ./build-device.sh
#        SIM=<simulator udid> ./build-device.sh      (the simulator; no profile)
#        SIM=none ./build-device.sh                  (build for it, install nowhere)
# BUNDLE names another app, to leave one that holds an account as it is.
# TACENTA_API_KEY and TACENTA_SERVER (default tacenta.com) go into the
# app's Info.plist. Without a key the app asks for the organisation's code.
# For the dev server: TACENTA_SERVER=localhost:4780.
# A real iPhone can't reach that one: use the simulator.
set -euo pipefail
cd "$(dirname "$0")"
root=$(git rev-parse --show-toplevel)
dist="$root/bindings/swift/dist"
if [ -n "${SIM:-}" ]; then
  platform=iphonesimulator; slice=ios-arm64-simulator; target=arm64-apple-ios16.0-simulator; out=build/manual-sim
else
  platform=iphoneos; slice=ios-arm64; target=arm64-apple-ios16.0; out=build/manual
fi
ffi="$dist/TacentaFFI.xcframework/$slice"
app="$out/TacentaChat.app"
sdk=$(xcrun --sdk "$platform" --show-sdk-path)
bundle=${BUNDLE:-com.natuvea.tacenta.chat}
rm -rf "$out"; mkdir -p "$app" "$out/mod"

echo "==> The Tacenta module"
xcrun --sdk "$platform" swiftc -target "$target" -sdk "$sdk" -O -parse-as-library \
  -module-name Tacenta -emit-module -emit-module-path "$out/mod/Tacenta.swiftmodule" \
  -emit-library -static -o "$out/libTacenta.a" \
  -Xcc -fmodule-map-file="$ffi/Headers/module.modulemap" -I "$ffi/Headers" \
  "$dist"/Sources/Tacenta/*.swift

sim_link=()
if [ -n "${SIM:-}" ]; then
  # The simulator reads entitlements from a section of the binary, as Xcode
  # writes them; the data-protection Keychain needs these.
  team=${TEAM:-SIMULATOR0}
  cat > "$out/sim.entitlements" <<ENT
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>application-identifier</key><string>$team.$bundle</string>
<key>keychain-access-groups</key><array><string>$team.$bundle</string></array>
<key>aps-environment</key><string>development</string>
</dict></plist>
ENT
  sim_link=(-Xlinker -sectcreate -Xlinker __TEXT -Xlinker __entitlements -Xlinker "$out/sim.entitlements")
fi
echo "==> The app"
xcrun --sdk "$platform" swiftc -target "$target" -sdk "$sdk" -O -parse-as-library \
  -module-name TacentaChat -I "$out/mod" \
  -Xcc -fmodule-map-file="$ffi/Headers/module.modulemap" -I "$ffi/Headers" \
  TacentaChat/*.swift \
  "$out/libTacenta.a" "$ffi/libtacenta_ffi.a" \
  -framework Security -framework LocalAuthentication -framework SystemConfiguration -framework AVFoundation -framework UserNotifications \
  -lc++ -lresolv ${sim_link[@]+"${sim_link[@]}"} -o "$app/TacentaChat"

echo "==> The bundle"
cat > "$app/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>$bundle</string>
<key>CFBundleExecutable</key><string>TacentaChat</string>
<key>CFBundleName</key><string>Tacenta</string>
<key>CFBundleDisplayName</key><string>Tacenta</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.1</string>
<key>CFBundleVersion</key><string>1</string>
<key>CFBundleSupportedPlatforms</key><array><string>$( [ -n "${SIM:-}" ] && echo iPhoneSimulator || echo iPhoneOS )</string></array>
<key>MinimumOSVersion</key><string>16.0</string>
<key>UIDeviceFamily</key><array><integer>1</integer></array>
<key>UILaunchScreen</key><dict/>
<key>UISupportedInterfaceOrientations</key><array><string>UIInterfaceOrientationPortrait</string><string>UIInterfaceOrientationLandscapeLeft</string><string>UIInterfaceOrientationLandscapeRight</string></array>
<key>UIRequiredDeviceCapabilities</key><array><string>arm64</string></array>
<key>UIBackgroundModes</key><array><string>remote-notification</string></array>
<key>NSCameraUsageDescription</key><string>The camera reads codes, and takes a picture for behind a chat if you ask.</string>
<key>TacentaAPIKey</key><string>${TACENTA_API_KEY:-}</string>
<key>TacentaServer</key><string>${TACENTA_SERVER:-tacenta.com}</string>
<key>NSFaceIDUsageDescription</key><string>Your face unlocks your account key, which never leaves this phone.</string>
</dict></plist>
PLIST
cp TacentaChat/PrivacyInfo.xcprivacy ../policy.json "$root"/{LICENSE,NOTICE,THIRD_PARTY_NOTICES,tooling/notices/MPL-SOURCE-OFFER.txt} "$app/"
if [ -n "${SIM:-}" ]; then
  codesign --force --sign - --timestamp=none "$app"
  [ "$SIM" = none ] && { echo "==> Built: $app"; exit 0; }
  echo "==> Install on the simulator"
  xcrun simctl install "$SIM" "$app"
  exit 0
fi
cp "$PROFILE" "$app/embedded.mobileprovision"
# Push only when the profile allows it (the App ID has Push Notifications).
aps=$(security cms -D -i "$PROFILE" | plutil -extract Entitlements.aps-environment raw -o - - 2>/dev/null || true)
cat > "$out/app.entitlements" <<ENT
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>application-identifier</key><string>$TEAM.$bundle</string>
<key>com.apple.developer.team-identifier</key><string>$TEAM</string>
<key>get-task-allow</key><true/>
<key>keychain-access-groups</key><array><string>$TEAM.$bundle</string></array>
${aps:+<key>aps-environment</key><string>$aps</string>}
</dict></plist>
ENT
# The certificate the profile names: the Mac may hold several teams'.
identity=$(security cms -D -i "$PROFILE" | plutil -extract DeveloperCertificates.0 raw -o - - | base64 -d | openssl x509 -inform der -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')
codesign --force --sign "$identity" --entitlements "$out/app.entitlements" --timestamp=none "$app"
codesign --verify --verbose=1 "$app"

echo "==> Install"
xcrun devicectl device install app --device "$DEVICE" "$app"
