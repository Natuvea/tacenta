/** What this package throws. */

/**
 * The kinds of `TacentaError`, the same in every language. A kind may be
 * added, so handle the ones you need and let the rest fall through.
 */
export const ERROR_KINDS = [
  /** The network failed. Try again. */
  "network",
  /**
   * The SDK could not get the server's details. Check the server name and
   * the connection.
   */
  "discovery",
  /** This API key is wrong or was revoked. Use a current key. */
  "unknownTenant",
  /** Someone in this tenant already has that username. Ask for another. */
  "usernameTaken",
  /**
   * The server does not allow that username. Ask for another: 3 to 32
   * letters, digits, '.', '_' or '-'.
   */
  "invalidUsername",
  /** The password is too weak. Ask for a stronger one. */
  "weakPassword",
  /** Sign-up was refused: it is closed, or the username is reserved. */
  "signUpRefused",
  /**
   * Sign-in was refused, or the session ended. On a phone, the account
   * may be on a new phone now. The error does not say which detail was
   * wrong, on purpose. With the 13 words or a password change, it can
   * also mean the API key was revoked.
   */
  "signInRefused",
  /**
   * This account was deleted, and nobody can use its username again. The
   * SDK has changed nothing that is kept on this computer. Stop reading,
   * say that the account was deleted, and let the person clear it:
   * `Devices.signOut`, or your app deletes the saved state. Never clear
   * it by yourself, as this is only the server's word.
   */
  "accountDeleted",
  /**
   * This address belongs to a different device, or the saved state
   * belongs to another person or device.
   */
  "identityMismatch",
  /** Nobody is registered at this address. */
  "notFound",
  /**
   * Too many requests, or too many messages are still on their way. If
   * `send` gave this, the message was not sent. Wait, then try again.
   */
  "rateLimited",
  /**
   * The server failed. Try again. `signUp` may have made the account
   * already: go on with `resumeSignUp`. For a password change, see
   * `Devices.changePassword`.
   */
  "serverFailure",
  /**
   * The saved state could not be saved, or was refused: it was changed,
   * it is too old, or its key is wrong. Do not delete it. If you wrote
   * your own store or sink, look at the error it threw.
   */
  "state",
  /**
   * The device's secure storage is locked or can't be reached, or the
   * person cancelled. Try again, and keep the saved state.
   */
  "storeUnavailable",
  /**
   * This person has not been checked. Nothing was sent. Scan their code
   * or check on a call.
   */
  "notChecked",
  /**
   * Only the person's phone can do this, or this computer was signed out.
   * Nothing changed. Use the phone.
   */
  "needsPhone",
  /**
   * This device can't keep the key safe the way it is now. The reason
   * says why, so your app can say what to turn on or install.
   */
  "deviceNotSecureEnough",
  /**
   * The faces or fingers on this device changed, or its screen lock was
   * turned off, so its key no longer works. On a phone, the 13 words
   * bring the account back. On a computer, add it again from the phone.
   */
  "deviceLockChanged",
  /**
   * The TypeScript SDK does not run in a browser or a browser extension,
   * because keys can't be kept safe there. Use Node.
   */
  "unsupportedPlatform",
  /**
   * Something your app passed in was wrong: a badly written name, a
   * message that is too long, or a scanned code that is old or of another
   * kind. Or the call can't be made now, for example after `shutdown`.
   */
  "invalidArgument",
  /**
   * Something went wrong that should not happen, in the SDK or in the
   * server's answer. Please report it.
   */
  "internal",
] as const;

/** What an app can branch on: the kind of a `TacentaError`. */
export type ErrorKind = (typeof ERROR_KINDS)[number];

/** Every error this package throws. */
export class TacentaError extends Error {
  constructor(
    /** The kind, to branch on. */
    public readonly kind: ErrorKind,
    message: string,
    /**
     * For `deviceNotSecureEnough` and `storeUnavailable`: a short code that
     * says why, such as `tpmNotAllowed` or `wrongPin` (see `tpmStore` and
     * `touchIdStore`).
     */
    public readonly reason?: string,
  ) {
    super(message);
    this.name = "TacentaError";
  }
}

function isKind(value: unknown): value is ErrorKind {
  return typeof value === "string" && (ERROR_KINDS as readonly string[]).includes(value);
}

/**
 * `thrown` as a `TacentaError`: its own kind and reason if it has them, and
 * `otherwise` if it has none.
 */
export function asTacentaError(thrown: unknown, otherwise: ErrorKind): TacentaError {
  if (thrown instanceof TacentaError) return thrown;
  const kind = (thrown as { kind?: unknown } | null)?.kind;
  const reason = (thrown as { reason?: unknown } | null)?.reason;
  const message = thrown instanceof Error ? thrown.message : String(thrown);
  return new TacentaError(
    isKind(kind) ? kind : otherwise,
    message,
    typeof reason === "string" ? reason : undefined,
  );
}

/** Refuse an argument that is missing: most often a variable nobody set. */
export function needText(value: unknown, refusal: string): void {
  if (typeof value !== "string" || value === "") throw new TacentaError("invalidArgument", refusal);
}
