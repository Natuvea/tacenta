# The Tacenta apps

An iPhone app (`ios/`) and an Android app (`android/`) on the Tacenta SDK.
They are early versions, and outside experts have not checked them.

- **Without an API key**, the app first asks for an organisation's code: its
  API key, scanned or pasted.
- **With your own key**, the app never asks.

The server comes from the build and never from a code. It is `tacenta.com`
unless you name another. A key in a build can be read by anyone who has the
app.

Do not replace an app that has a key with a build that has none: its accounts
open, but the password can't be changed, and there is no place to give a code.

Start each command below at the top of the repository. You need Rust and
`protoc`.

## Android

You also need JDK 17 or later, and the Android SDK and NDK (`ANDROID_HOME`,
`ANDROID_NDK_HOME`). First build the SDK, once:

```bash
bindings/android/build-aar.sh
```

Then the app, without a key:

```bash
(cd apps/android && ./gradlew :app:assembleDebug)
```

Or with your own key and server:

```bash
(cd apps/android && ./gradlew :app:assembleDebug -Ptacenta.apiKey="$YOUR_KEY" -Ptacenta.server=chat.example.org)
```

Put it on a phone:

```bash
adb install -r apps/android/app/build/outputs/apk/debug/app-debug.apk
```

A debug build is for your own phone only. To give the app to others, first
change `applicationId` in `apps/android/app/build.gradle.kts` to your own. In
`apps/android/app/src/main/AndroidManifest.xml`, change the name
(`android:label`). The icon is Tacenta's: put your own in its place. Then build
`:app:assembleRelease` in place of `:app:assembleDebug`, and
[sign it](https://developer.android.com/studio/publish/app-signing) with your
own key.

Alerts for new messages come through Google. They need your own Firebase
project and its four settings: `-Ptacenta.fcmProject=`, `-Ptacenta.fcmAppId=`,
`-Ptacenta.fcmApiKey=` and `-Ptacenta.fcmSender=`. Without them the app works,
with no alerts.

The tests need no phone:

```bash
(cd apps/android && ./gradlew :app:testDebugUnitTest)
```

## iPhone

You also need a Mac with Xcode and [XcodeGen](https://github.com/yonaskolb/XcodeGen).
First build the SDK, once:

```bash
bindings/swift/build-xcframework.sh
```

A simulator needs nothing more. A real iPhone needs two changes:

- In `apps/ios/project.yml`, change `PRODUCT_BUNDLE_IDENTIFIER` to a name of
  your own. A free Apple team has no alerts, so with one, delete the
  `entitlements` block there too.
- Set your Apple team, after the `=`:

```bash
export TACENTA_TEAM=
```

Then make the Xcode project, without a key:

```bash
(cd apps/ios && TACENTA_API_KEY= TACENTA_SERVER= xcodegen)
```

Or with your own key and server:

```bash
(cd apps/ios && TACENTA_API_KEY="$YOUR_KEY" TACENTA_SERVER=chat.example.org xcodegen)
```

Open it, and press Run:

```bash
open apps/ios/TacentaChat.xcodeproj
```

The tests need no phone:

```bash
apps/ios/test.sh
```

`xcodegen` writes the key into the project, so run it again to change it.
`build-device.sh` builds without Xcode's build service; its first lines say how.

## For the stores

`apps/store-build.sh` builds either app the way the App Store and Google Play
take it, with no API key in it. It uploads nothing. Run it with no arguments
to see how. An iPhone store build leaves the Xcode project without a key: run
`xcodegen` again before you press Run. Before you give the app to others, change the app's name and id as
above (the iPhone app's name is `INFOPLIST_KEY_CFBundleDisplayName` in
`ios/project.yml`), and put your own icon in
`ios/TacentaChat/Assets.xcassets/AppIcon.appiconset/icon.png` and
`android/app/src/main/res/drawable-nodpi/icon_art.png`: the ones here are
Tacenta's.

## A server on your own computer

You also need Node, `wasm-pack` and `wasm-bindgen`
([which versions](../sdk/typescript/BUILDING.md)). Build it, once:

```bash
cargo build -p tacenta-server -p tacenta-gateway
(cd sdk/typescript && npm install && npm run build:wasm:harness && npm run build)
```

Start it, and leave it running:

```bash
node apps/dev-server.mjs
```

It makes a key and keeps it in `apps/.dev-server/api-key`. Build the app with
that key, and with `localhost:4780` as the server. An Android phone or emulator
also needs `adb reverse tcp:4780 tcp:4780`. A real iPhone can't reach this
server: use the simulator.
