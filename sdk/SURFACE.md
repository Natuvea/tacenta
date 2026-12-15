# The SDK surface

Generated from `sdk/surface.json` by `tooling/surface-grid.py`; do not edit.
A cell is the symbol that head exposes for the call, or a dash where the head
does not have it yet, with the gap named beneath the table. Each head's test
suite checks itself against the manifest, so this grid cannot drift from the
code without a test failing (decision 0090).

## Tenant

One tenant: connected with its API key (and the server's name, hosted Tacenta by default), it signs users up and in.

| Call | rust | typescript | swift | kotlin |
|---|---|---|---|---|
| connect | `Tenant::connect` | `Tenant.connect` | `Tenant.connect` | `Tenant.connect` |
| signUp | `Tenant::sign_up` | `Tenant.signUp` | `Tenant.signUp` | `Tenant.signUp` |
| signIn | `Tenant::sign_in` | `Tenant.signIn` | `Tenant.signIn` | `Tenant.signIn` |

## Client

One signed-in user on one device.

| Call | rust | typescript | swift | kotlin |
|---|---|---|---|---|
| address | `Client::address` | `Client.address` | `Client.address` | `Client.address` |
| find | `Client::find` | `Client.find` | `Client.find` | `Client.find` |
| send | `Client::send` | `Client.send` | `Client.send` | `Client.send` |
| changePassword | `Client::change_password` | `Client.changePassword` | `Client.changePassword` | `Client.changePassword` |
| messages | `Client::messages` | `Client.messages` | `Client.messages` | `Client.messages` |
| shutdown | `Client::shutdown` | `Client.shutdown` | `Client.shutdown` | `Client.shutdown` |

## Messages

What `messages` returns. Swift iterates it with `for try await`, Kotlin collects `asFlow()`, TypeScript loops with `for await`.

| Call | rust | typescript | swift | kotlin |
|---|---|---|---|---|
| next | `Messages::next` | - | `Messages.next` | `Messages.next` |

- **next**: TypeScript's `messages` is an async generator: `for await` calls the language's own `next`, so there is no class of the package's to name.

## Errors

Every head raises one error type whose kind an app branches on: Rust `Error::kind()` gives an `ErrorKind` (and `as_str()` its name as the other heads spell it); TypeScript throws `TacentaError` with a `kind` and the detail in `message`; Swift throws `ClientError` with one case per kind and the detail in `reason`; Kotlin throws `ClientException` with one subclass per kind and the detail in `reason`. The kind is the contract and may gain members, so handle the ones you branch on and let the rest fall through; the detail is a string for a log line, not for matching on. Checked by the same tests as the calls.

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
| IdentityMismatch | `ErrorKind::IdentityMismatch` | `"identityMismatch"` | `ClientError.IdentityMismatch` | `ClientException.IdentityMismatch` |
| NotFound | `ErrorKind::NotFound` | `"notFound"` | `ClientError.NotFound` | `ClientException.NotFound` |
| RateLimited | `ErrorKind::RateLimited` | `"rateLimited"` | `ClientError.RateLimited` | `ClientException.RateLimited` |
| ServerFailure | `ErrorKind::ServerFailure` | `"serverFailure"` | `ClientError.ServerFailure` | `ClientException.ServerFailure` |
| State | `ErrorKind::State` | `"state"` | `ClientError.State` | `ClientException.State` |
| StoreUnavailable | `ErrorKind::StoreUnavailable` | `"storeUnavailable"` | `ClientError.StoreUnavailable` | `ClientException.StoreUnavailable` |
| UnsupportedPlatform | `ErrorKind::UnsupportedPlatform` | `"unsupportedPlatform"` | `ClientError.UnsupportedPlatform` | `ClientException.UnsupportedPlatform` |
| InvalidArgument | `ErrorKind::InvalidArgument` | `"invalidArgument"` | `ClientError.InvalidArgument` | `ClientException.InvalidArgument` |
| Internal | `ErrorKind::Internal` | `"internal"` | `ClientError.Internal` | `ClientException.Internal` |

- **Network**: The network or the transport failed; retry later.
- **Discovery**: The service document could not be fetched or read.
- **UnknownTenant**: The API key selects no tenant.
- **UsernameTaken**: The username is already taken in this tenant.
- **InvalidUsername**: The username is not one the server accepts.
- **WeakPassword**: The password is too weak.
- **SignUpRefused**: A sign-up was refused for another reason: registration is closed, or the handle is reserved.
- **SignInRefused**: The credentials were refused, or the session expired; coarse by design.
- **IdentityMismatch**: The address is bound to a different device identity (trust on first use); also a sealed state offered to a user or device it was not sealed for.
- **NotFound**: The address is not registered.
- **RateLimited**: The server asked for a slower pace: too many failed sign-ins, too many directory lookups, or the recipient's queue is full. Back off and retry.
- **ServerFailure**: The server could not process the request; nothing was applied. Retry.
- **State**: The persisted state was refused: altered, older than the last send, or its secure-storage key is wrong; whatever else a SecureStore raises surfaces here. Do not delete the blob.
- **StoreUnavailable**: The platform's secure store could not be reached (a Keychain before first unlock, a Keystore that needs the user). Nothing was refused: retry after unlock and keep the blob.
- **UnsupportedPlatform**: This head does not run on this platform: the TypeScript head in a browser or a browser extension, where keys and the rollback counter cannot be kept safe (decision 0150). Not retryable; no native head raises it.
- **InvalidArgument**: The caller's own input was wrong: a malformed address or config, a message over the size limit.
- **Internal**: A protocol or cryptographic failure, or a bug: worth reporting.
