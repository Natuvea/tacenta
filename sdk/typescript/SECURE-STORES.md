# The secure stores

A store holds a 32-byte key and a counter that only goes up. The saved state
is encrypted under that key and bound to that counter, so the file alone
cannot be read, and an older copy put back is noticed. This page is the detail
behind "Stay signed in" on
[tacenta.com/sdk/typescript](https://tacenta.com/sdk/typescript/).

Give `signInComputer` a sink and a store, and the device is kept. A save that
fails refuses that call, and the state saved before it stays good. Without the
pair, the device lasts as long as the client. A sink of your own can write the
state in the same transaction as your messages.

## Mac: `touchIdStore`

`touchIdStore(dir, service)` is the Mac's: the key is made by the Mac's Secure
Enclave, never leaves it, and is used only with a finger on Touch ID (adding
or removing a finger kills it); the counter is in the login keychain. Node
reaches the Secure Enclave through macOS's own `osascript`, so nothing needs
installing. It is the same store, file for file, as the Rust crate's
`TouchIdStore` and the CLI's. Nothing touches the Secure Enclave until the key
is first asked for, and the first finger comes before the key is kept. A Mac
that can't make the key (no Secure Enclave, no Touch ID, no finger enrolled)
is `deviceNotSecureEnough`: with nothing kept yet, sign in without a store. A
cancelled prompt is `storeUnavailable` `cancelled`, a lockout after wrong
fingers `fingerLocked`; both keep the state. If the fingers on this Mac
changed since, it is `deviceLockChanged`: the kept state can't be opened
again, so start with a new `dir`, `service` and state file, and the phone adds
this computer again. Anywhere but a Mac it is `deviceNotSecureEnough`
`unsupportedSystem`. The Touch ID box names macOS's helper, "osascript", and
its own words; macOS does not show a reason given for this kind of key, so say
what the finger is for just before asking, as the `chat` example does.

## Linux and Windows: `tpmStore`

`tpmStore(dir, service, pin)` keeps the key in the computer's TPM security
chip, opened with a PIN of six to thirty-two digits that the chip limits
guesses on. On Windows it needs nothing installed (a PowerShell helper; the
counter is in Credential Manager). On Linux it needs `tpm2-tools`,
`secret-tool` (package `libsecret-tools` on Debian and Ubuntu, `libsecret`
elsewhere) and a running keyring, GNOME Keyring or KWallet, for the counter: a
desktop has one, a server or a plain ssh session does not. `await
tpmShortestPin()` says how many digits this chip needs so that guessing the
PIN takes ten years on average: six on a Linux chip after the setup step
below, seven on Windows. It checks the chip before the PIN is ever sent and
refuses a chip whose guess limit is off, weak, or can be cleared, as
`deviceNotSecureEnough` with a `reason`: `noTpm`, `tpmNotAllowed` (on most
Linux systems the user must be in the `tss` group), `addonMissing` (install
`tpm2-tools` and `secret-tool`), `tpmChecksFailed`, `softwareTpm` (a software
chip, as in most virtual machines) or `unsupportedSystem`. A wrong PIN is
`storeUnavailable` with reason `wrongPin`, a chip that has stopped taking
guesses for now `pinLocked`, a PIN shorter than the chip needs `pinTooShort`,
and a keyring that is locked or not running `keyringLocked`. A PIN or service
name the store can't take is `invalidArgument`. `validPin` says whether a PIN
will be taken. `TACENTA_REAL_TPM=1 npm test` also runs its tests on the real
chip, spending one guess.

On Windows each call to the store starts a helper process (about a second),
and Credential Manager needs a logged-in session.

## The setup step on Linux

Most Linux computers need a one-time admin step first, from the top folder of
a copy of the repository: `sudo sdk/linux/tacenta-tpm-setup.sh <username>`
adds the user to `tss` and, if the chip has no lockout password, sets a random
one that is never kept (first setting the limit to 32 wrong PINs, then one
every two hours, if the chip allowed more). Without that password anyone who
can run programs on the computer can reset the chip's count of wrong PINs. The
cost: the chip's wrong-PIN lockout can then only be undone by clearing the
chip in the firmware settings. A chip that already has one is left alone.
