#!/usr/bin/env bash
# Build an app the way the stores take it. It uploads nothing.
#
#   apps/store-build.sh ios <build number> [more settings for xcodebuild]
#   apps/store-build.sh android <build number> [more settings for gradlew]
#
# Each upload needs a higher build number than the one before. Build the SDK
# first (apps/README.md). TACENTA_API_KEY is the organisation everybody is in
# who joins no other; anyone with the app can read it. Without it the app asks
# for a code first. TACENTA_SERVER names a server other than tacenta.com.
#
# iPhone: TACENTA_TEAM is your Apple team. Without it the archive is unsigned,
# to try the build. Android: TACENTA_KEYSTORE is your upload key's file, with
# the alias "upload", and TACENTA_KEYSTORE_PASSWORD its password. Without them
# the bundle is unsigned.
set -euo pipefail
app=${1:-} build=${2:-}
[[ "$build" =~ ^[1-9][0-9]*$ ]] || { sed -n '2,18s/^# \{0,1\}//p' "$0" >&2; exit 2; }
shift 2
server=${TACENTA_SERVER:-tacenta.com} key=${TACENTA_API_KEY:-}

stop() { echo "store-build: $1" >&2; exit 1; }
[[ -z "$key" || "$key" =~ ^tct_[0-9a-f]{64}$ ]] || stop "TACENTA_API_KEY is not an API key"
if [ -n "${TACENTA_KEYSTORE:-}" ]; then
  [ -f "$TACENTA_KEYSTORE" ] || stop "no file at TACENTA_KEYSTORE"
  [ -n "${TACENTA_KEYSTORE_PASSWORD:-}" ] || stop "TACENTA_KEYSTORE_PASSWORD is not set"
  TACENTA_KEYSTORE=$(cd "$(dirname "$TACENTA_KEYSTORE")" && pwd)/$(basename "$TACENTA_KEYSTORE")
  export TACENTA_KEYSTORE TACENTA_KEYSTORE_PASSWORD
else
  unset TACENTA_KEYSTORE
fi

cd "$(dirname "$0")"
here=$PWD
case "$app" in
ios)
  # A program that leaks pipes can use up the memory for all of them. Each then
  # holds 512 bytes, not 65536, and xcodebuild waits for its build service for ever.
  room=$(python3 -c 'import os
r, w = os.pipe(); os.set_blocking(w, False); print(os.write(w, bytes(65536)))')
  [ "$room" -ge 16384 ] || stop "a pipe holds only $room bytes, so xcodebuild would hang: see what holds the pipes (sudo lsof -n | grep PIPE)"
  cd ios
  out=build/store/TacentaChat.xcarchive
  rm -rf "$out"
  TACENTA_API_KEY=$key TACENTA_SERVER=$server TACENTA_TEAM=${TACENTA_TEAM:-} xcodegen --quiet
  signing=()
  [ -n "${TACENTA_TEAM:-}" ] || signing=(CODE_SIGNING_ALLOWED=NO)
  xcodebuild -quiet -project TacentaChat.xcodeproj -scheme TacentaChat -configuration Release \
    -destination generic/platform=iOS -archivePath "$out" CURRENT_PROJECT_VERSION="$build" \
    ${signing[@]+"${signing[@]}"} "$@" archive
  plist=$out/Products/Applications/TacentaChat.app/Info.plist
  got=$(for k in CFBundleVersion TacentaServer TacentaAPIKey; do plutil -extract $k raw "$plist"; done)
  want=$(printf '%s\n' "$build" "$server" "$key")
  [ "$got" = "$want" ] || stop "the archive has another build number, server or API key"
  signed=signed; [ -n "${TACENTA_TEAM:-}" ] || signed=unsigned
  echo "store-build: the Xcode project has this build's key now; run xcodegen again before you press Run"
  ;;
android)
  cd android
  out=app/build/outputs/bundle/release/app-release.aab
  rm -f "$out"
  ./gradlew -q :app:bundleRelease "$@" -Ptacenta.build="$build" -Ptacenta.server="$server" -Ptacenta.apiKey="$key"
  names=$(unzip -Z1 "$out")
  for f in LICENSE NOTICE NOTICES THIRD_PARTY_NOTICES MPL-SOURCE-OFFER.txt; do
    grep -qx "base/assets/licences/$f" <<<"$names" || stop "the bundle has no $f"
  done
  signed=unsigned
  if [ -n "${TACENTA_KEYSTORE:-}" ]; then
    # Not the output of -verify alone: it ends well for an unsigned file too.
    grep -q '^META-INF/.*\.SF$' <<<"$names" && jarsigner -verify "$out" >/dev/null || stop "the bundle is not signed"
    signed=signed
  fi
  ;;
*) echo "store-build: ios or android" >&2; exit 2 ;;
esac
echo "store-build: $app build $build for $server, ${key:+with a key, }$signed: $here/$app/$out"
