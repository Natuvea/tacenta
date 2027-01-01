# The Tacenta apps

An iPhone app (`ios/`) and an Android app (`android/`) on the Tacenta SDK.
They are early versions, and outside experts have not checked them.

- **With your own API key**, everybody is in your organisation unless they
  choose "Join your organisation", on the first screen or later in Me, and
  give another one's code: its API key, scanned or pasted.
- **Without a key**, the app asks for a code first.

The server comes from the build and never from a code. It is `tacenta.com`
unless you name another. A key in a build can be read by anyone who has the
app.

Do not replace an app that has a key with a build that has none: its accounts
open, but the password can't be changed, and there is no place to give a code.
People see and message only those in their own organisation.

In a build with a key, a phone can hold two accounts: one in your organisation
and one in another. Me switches between them, and each keeps its own name,
friends and chats. Only one is open at a time. Messages to the other wait at
the server, with no alert, until the person switches to it. The code for both
is in `AccountPlace` (`Organisation.swift`, `Organisation.kt`). The words "Tacenta"
on those buttons are in `AppModel` and the first screens: put in your own name.

`policy.json` has the words both apps use for the terms, blocking, reports and
deleting an account, with the links and the address reports go to. They are
Natuvea's: before you give the app to others, put in your own. Raise `version`
when your terms change, and everyone is asked to agree again.

A person deletes their account in Settings, under Account. It goes at once, with
its chats on that phone. A second account on the phone stays, and so do chats
on a computer. Your server must allow it, with `TACENTA_ACCOUNT_DELETION=on`.
With `GATEWAY_ACCOUNT_DELETION=on` too, someone who has lost the phone can ask
on the web, with the password. Opening the app within 30 days stops that, and
the app then says that someone asked. `dev-server.mjs` turns both on, but keeps
its accounts in memory, so asking on the web answers 503 there: that needs a
server and gateway on PostgreSQL. The words under `delete` say how long your
backups keep an account: put in your own number of days.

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
project, with an Android app in it named like your `applicationId`. Give the
build its `google-services.json` with `-Ptacenta.googleServices=/path/to/it`,
or the four settings from it: `-Ptacenta.fcmProject=`, `-Ptacenta.fcmAppId=`,
`-Ptacenta.fcmApiKey=` and `-Ptacenta.fcmSender=`, which win over the file.
Without them the app works, with no alerts.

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
take it, with the API key in `TACENTA_API_KEY`, if you set one. It uploads
nothing. Run it with no arguments to see how. An iPhone store build leaves its
key and server in the Xcode project: run `xcodegen` again before you press Run. Before you give the app to others, change the app's name and id as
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
