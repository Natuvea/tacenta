#!/usr/bin/env bash
# Build an app the way the stores take it. It uploads nothing.
#
#   apps/store-build.sh ios <build number> [more settings for xcodebuild]
#   apps/store-build.sh android <build number> [more settings for gradlew]
#
# Each upload needs a higher build number than the one before. Build the SDK
# first (apps/README.md). The app carries no API key and uses tacenta.com,
# unless TACENTA_SERVER names another server.
#
# iPhone: TACENTA_TEAM is your Apple team. Without it the archive is unsigned,
# to try the build. Android: TACENTA_KEYSTORE is your upload key's file, with
# the alias "upload", and TACENTA_KEYSTORE_PASSWORD its password. Without them
# the bundle is unsigned.
set -euo pipefail
app=${1:-} build=${2:-}
[[ "$build" =~ ^[1-9][0-9]*$ ]] || { sed -n '2,17s/^# \{0,1\}//p' "$0" >&2; exit 2; }
shift 2
server=${TACENTA_SERVER:-tacenta.com}

stop() { echo "store-build: $1" >&2; exit 1; }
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
  cd ios
  out=build/store/TacentaChat.xcarchive
  rm -rf "$out"
  TACENTA_API_KEY='' TACENTA_SERVER=$server TACENTA_TEAM=${TACENTA_TEAM:-} xcodegen --quiet
  signing=()
  [ -n "${TACENTA_TEAM:-}" ] || signing=(CODE_SIGNING_ALLOWED=NO)
  xcodebuild -quiet -project TacentaChat.xcodeproj -scheme TacentaChat -configuration Release \
    -destination generic/platform=iOS -archivePath "$out" CURRENT_PROJECT_VERSION="$build" \
    ${signing[@]+"${signing[@]}"} "$@" archive
  plist=$out/Products/Applications/TacentaChat.app/Info.plist
  got=$(for k in CFBundleVersion TacentaServer TacentaAPIKey; do plutil -extract $k raw "$plist"; done)
  [ "$got" = "$build"$'\n'"$server" ] || stop "the archive is not as asked: $got"
  signed=signed; [ -n "${TACENTA_TEAM:-}" ] || signed=unsigned
  echo "store-build: the Xcode project has no key now; run xcodegen again before you press Run"
  ;;
android)
  cd android
  out=app/build/outputs/bundle/release/app-release.aab
  rm -f "$out"
  ./gradlew -q :app:bundleRelease "$@" -Ptacenta.build="$build" -Ptacenta.server="$server" -Ptacenta.apiKey=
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
echo "store-build: $app build $build for $server, $signed: $here/$app/$out"
