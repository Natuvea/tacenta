# The SDK surface

Generated from `sdk/surface.json` by `tooling/surface-grid.py`; do not edit.
One column per language. A cell is the name of the call there; a dash means
that language does not have it, and the line under the table says why. Each
language's tests check this list against its code.

## Tenant

One tenant: connected with its API key (and the server's name, hosted Tacenta by default). Every account is a phone's: the phone signs up, and a computer signs in for its phone to add.

| Call | rust | typescript | swift | kotlin |
|---|---|---|---|---|
| connect | `Tenant::connect` | `Tenant.connect` | `Tenant.connect` | `Tenant.connect` |
| signUp | `Tenant::sign_up` | - | `Tenant.signUp` | `Tenant.signUp` |
| resumeSignUp | `Tenant::resume_sign_up` | - | `Tenant.resumeSignUp` | `Tenant.resumeSignUp` |
| signIn | `Tenant::sign_in` | - | `Tenant.signIn` | `Tenant.signIn` |
| appOpened | `Tenant::app_opened` | - | `Tenant.appOpened` | `Tenant.appOpened` |
| deletionNoticeShown | `Tenant::deletion_notice_shown` | - | `Tenant.deletionNoticeShown` | `Tenant.deletionNoticeShown` |
| signInComputer | `Tenant::sign_in_computer` | `Tenant.signInComputer` | `Tenant.signInComputer` | `Tenant.signInComputer` |
| moveToThisPhone | `Tenant::move_to_this_phone` | - | `Tenant.moveToThisPhone` | `Tenant.moveToThisPhone` |
| recoverOnThisPhone | `Tenant::recover_on_this_phone` | - | `Tenant.recoverOnThisPhone` | `Tenant.recoverOnThisPhone` |

- **signUp**: Phone only.
- **resumeSignUp**: Phone only.
- **signIn**: Phone only.
- **appOpened**: Phone only.
- **deletionNoticeShown**: Phone only.
- **moveToThisPhone**: Phone only.
- **recoverOnThisPhone**: Phone only.

## Client

One signed-in user on one device, a phone or a computer.

| Call | rust | typescript | swift | kotlin |
|---|---|---|---|---|
| address | `Client::address` | `Client.address` | `Client.address` | `Client.address` |
| send | `Client::send` | `Client.send` | `Client.send` | `Client.send` |
| messages | `Client::messages` | `Client.messages` | `Client.messages` | `Client.messages` |
| pause | `Client::pause` | - | `Client.pause` | `Client.pause` |
| resume | `Client::resume` | - | `Client.resume` | `Client.resume` |
| shutdown | `Client::shutdown` | `Client.shutdown` | `Client.shutdown` | `Client.shutdown` |
| alerts | `Client::alerts` | `Client.alerts` | `Client.alerts` | `Client.alerts` |
| acknowledgeAlert | `Client::acknowledge_alert` | `Client.acknowledgeAlert` | `Client.acknowledgeAlert` | `Client.acknowledgeAlert` |
| setPush | `Client::set_push` | - | `Client.setPush` | `Client.setPush` |

- **pause**: Phone only: a computer app is not put to sleep.
- **resume**: Phone only: a computer app is not put to sleep.
- **setPush**: Phone only.

## ContactChecks

The people this user has checked (`client.contacts()`). A message goes only to someone checked; checking happens on the phone, by scanning each other's codes or by numbers read aloud on a video call.

| Call | rust | typescript | swift | kotlin |
|---|---|---|---|---|
| check | `ContactChecks::check` | - | `ContactChecks.check` | `ContactChecks.check` |
| checkByCall | `ContactChecks::check_by_call` | - | `ContactChecks.checkByCall` | `ContactChecks.checkByCall` |
| list | `ContactChecks::list` | `Contacts.list` | `ContactChecks.list` | `ContactChecks.list` |
| block | `ContactChecks::block` | - | `ContactChecks.block` | `ContactChecks.block` |
| unblock | `ContactChecks::unblock` | - | `ContactChecks.unblock` | `ContactChecks.unblock` |
| remove | `ContactChecks::remove` | - | `ContactChecks.remove` | `ContactChecks.remove` |

- **check**: Phone only.
- **checkByCall**: Phone only.
- **block**: Phone only. The computer's list leaves out whom the phone blocked.
- **unblock**: Phone only. The computer's list leaves out whom the phone blocked.
- **remove**: Phone only. The computer's list leaves out whom the phone removed.

## Devices

This account's devices (`client.devices()`): the phone and at most one computer.

| Call | rust | typescript | swift | kotlin |
|---|---|---|---|---|
| profile | `Devices::profile` | `Devices.profile` | `Devices.profile` | `Devices.profile` |
| add | `Devices::add` | - | `Devices.add` | `Devices.add` |
| moveTo | `Devices::move_to` | - | `Devices.moveTo` | `Devices.moveTo` |
| keepSignedIn | `Devices::keep_signed_in` | - | `Devices.keepSignedIn` | `Devices.keepSignedIn` |
| remove | `Devices::remove` | - | `Devices.remove` | `Devices.remove` |
| signOut | `Devices::sign_out` | `Devices.signOut` | `Devices.signOut` | `Devices.signOut` |
| backUp | `Devices::back_up` | - | `Devices.backUp` | `Devices.backUp` |
| changePassword | `Devices::change_password` | - | `Devices.changePassword` | `Devices.changePassword` |
| newWords | `Devices::new_words` | - | `Devices.newWords` | `Devices.newWords` |
| deleteAccount | `Devices::delete_account` | - | `Devices.deleteAccount` | `Devices.deleteAccount` |
| appOpened | `Devices::app_opened` | - | `Devices.appOpened` | `Devices.appOpened` |
| deletionNoticeShown | `Devices::deletion_notice_shown` | - | `Devices.deletionNoticeShown` | `Devices.deletionNoticeShown` |
| deletionState | `Devices::deletion_state` | - | `Devices.deletionState` | `Devices.deletionState` |

- **add**: Phone only.
- **moveTo**: Phone only.
- **keepSignedIn**: Phone only.
- **remove**: Phone only.
- **backUp**: Phone only.
- **changePassword**: Phone only.
- **newWords**: Phone only.
- **deleteAccount**: Phone only.
- **appOpened**: Phone only.
- **deletionNoticeShown**: Phone only.
- **deletionState**: Phone only.

## Messages

What `messages` returns. Swift iterates it with `for try await`, Kotlin collects `asFlow()`, TypeScript loops with `for await`.

| Call | rust | typescript | swift | kotlin |
|---|---|---|---|---|
| next | `Messages::next` | - | `Messages.next` | `Messages.next` |

- **next**: TypeScript's `messages` is an async generator: `for await` calls the language's own `next`, so there is no class of the package's to name.

## Errors

Every SDK has one error type, and your app looks at its kind. Rust: `Error::kind()` gives an `ErrorKind`, and `as_str()` gives its name as TypeScript spells it. TypeScript: `TacentaError` with a `kind`, the detail in `message`, and for `deviceNotSecureEnough` and `storeUnavailable` a short `reason`. Swift: `ClientError`, one case per kind, with a `reason`. Kotlin: `ClientException`, one subclass per kind, with a `reason`. A kind may be added, so handle the ones you need and let the rest fall through. The detail is for a log line, not for your code to match on, but the reason of `deviceNotSecureEnough` starts with a short code that says why, and that of `storeUnavailable` may start with one too, such as `keyringLocked`.

| Kind | rust | typescript | swift | kotlin |
|---|---|---|---|---|
| Network | `ErrorKind::Network` | `"network"` | `ClientError.Network` | `ClientException.Network` |
| Discovery | `ErrorKind::Discovery` | `"discovery"` | `ClientError.Discovery` | `ClientException.Discovery` |
| UnknownTenant | `ErrorKind::UnknownTenant` | `"unknownTenant"` | `ClientError.UnknownTenant` | `ClientException.UnknownTenant` |
| UsernameTaken | `ErrorKind::UsernameTaken` | `"usernameTaken"` | `ClientError.UsernameTaken` | `ClientException.UsernameTaken` |
| InvalidUsername | `ErrorKind::InvalidUsername` | `"invalidUsername"` | `ClientError.InvalidUsername` | `ClientException.InvalidUsername` |
| WeakPassword | `ErrorKind::WeakPassword` | `"weakPassword"` | `ClientError.WeakPassword` | `ClientException.WeakPassword` |
| SignUpRefused | `ErrorKind::SignUpRefused` | `"signUpRefused"` | `ClientError.SignUpRefused` | `ClientException.SignUpRefused` |
| SignInRefused | `ErrorKind::SignInRefused` | `"signInRefused"` | `ClientError.SignInRefused` | `ClientException.SignInRefused` |
| AccountDeleted | `ErrorKind::AccountDeleted` | `"accountDeleted"` | `ClientError.AccountDeleted` | `ClientException.AccountDeleted` |
| IdentityMismatch | `ErrorKind::IdentityMismatch` | `"identityMismatch"` | `ClientError.IdentityMismatch` | `ClientException.IdentityMismatch` |
| NotFound | `ErrorKind::NotFound` | `"notFound"` | `ClientError.NotFound` | `ClientException.NotFound` |
| RateLimited | `ErrorKind::RateLimited` | `"rateLimited"` | `ClientError.RateLimited` | `ClientException.RateLimited` |
| ServerFailure | `ErrorKind::ServerFailure` | `"serverFailure"` | `ClientError.ServerFailure` | `ClientException.ServerFailure` |
| State | `ErrorKind::State` | `"state"` | `ClientError.State` | `ClientException.State` |
| StoreUnavailable | `ErrorKind::StoreUnavailable` | `"storeUnavailable"` | `ClientError.StoreUnavailable` | `ClientException.StoreUnavailable` |
| NotChecked | `ErrorKind::NotChecked` | `"notChecked"` | `ClientError.NotChecked` | `ClientException.NotChecked` |
| NeedsPhone | `ErrorKind::NeedsPhone` | `"needsPhone"` | `ClientError.NeedsPhone` | `ClientException.NeedsPhone` |
| DeviceNotSecureEnough | `ErrorKind::DeviceNotSecureEnough` | `"deviceNotSecureEnough"` | `ClientError.DeviceNotSecureEnough` | `ClientException.DeviceNotSecureEnough` |
| DeviceLockChanged | `ErrorKind::DeviceLockChanged` | `"deviceLockChanged"` | `ClientError.DeviceLockChanged` | `ClientException.DeviceLockChanged` |
| UnsupportedPlatform | `ErrorKind::UnsupportedPlatform` | `"unsupportedPlatform"` | `ClientError.UnsupportedPlatform` | `ClientException.UnsupportedPlatform` |
| InvalidArgument | `ErrorKind::InvalidArgument` | `"invalidArgument"` | `ClientError.InvalidArgument` | `ClientException.InvalidArgument` |
| Internal | `ErrorKind::Internal` | `"internal"` | `ClientError.Internal` | `ClientException.Internal` |

- **Network**: The network failed. Try again.
- **Discovery**: The SDK could not get the server's details. Check the server name and the connection.
- **UnknownTenant**: This API key is wrong or was revoked. Use a current key.
- **UsernameTaken**: Someone in this tenant already has that username. Ask for another.
- **InvalidUsername**: The server does not allow that username. Ask for another: 3 to 32 letters, digits, '.', '_' or '-'.
- **WeakPassword**: The password is too weak. Ask for a stronger one.
- **SignUpRefused**: Sign-up was refused: it is closed, or the username is reserved.
- **SignInRefused**: Sign-in was refused, or the session ended. On a phone, the account may be on a new phone now. The error does not say which detail was wrong, on purpose. With the 13 words or a password change, it can also mean the API key was revoked.
- **AccountDeleted**: This account was deleted, and nobody can use its username again. If this phone asked for it, the SDK has wiped what it saved here: clear the account from your app. If not, the SDK has changed nothing: say that the account was deleted, and let the person clear it. Never clear it by yourself, as this is only the server's word.
- **IdentityMismatch**: This address belongs to a different device, or the saved state belongs to another person or device.
- **NotFound**: Nobody is registered at this address.
- **RateLimited**: Too many requests, or too many messages are still on their way. If `send` gave this, the message was not sent. Wait, then try again.
- **ServerFailure**: The server failed. Try again. `signUp` may have made the account already: go on with `resumeSignUp`. For a password change, see `Devices.changePassword`.
- **State**: The saved state could not be saved, or was refused: it was changed, it is too old, or its key is wrong. Do not delete it. If you wrote your own store or sink, look at the error it threw.
- **StoreUnavailable**: The device's secure storage is locked or can't be reached, or the person cancelled. Try again, and keep the saved state.
- **NotChecked**: This person has not been checked. Nothing was sent. Scan their code or check on a call.
- **NeedsPhone**: Only the person's phone can do this, or this computer was signed out. Nothing changed. Use the phone.
- **DeviceNotSecureEnough**: This device can't keep the key safe the way it is now. The reason says why, so your app can say what to turn on or install.
- **DeviceLockChanged**: The faces or fingers on this device changed, or its screen lock was turned off, so its key no longer works. On a phone, the 13 words bring the account back. On a computer, add it again from the phone.
- **UnsupportedPlatform**: The TypeScript SDK does not run in a browser or a browser extension, because keys can't be kept safe there. Use Node.
- **InvalidArgument**: Something your app passed in was wrong: a badly written name, a message that is too long, or a scanned code that is old or of another kind. Or the call can't be made now, for example after `shutdown`.
- **Internal**: Something went wrong that should not happen, in the SDK or in the server's answer. Please report it.
