/**
 * Test-only: what the end-to-end tests and the cross-language harness need
 * beyond the app surface. Works only against a harness build of the module
 * (`npm run build:wasm:harness`); the package's `exports` map does not
 * include this file, and the published module has no such methods.
 */

import { TacentaHandle } from "../wasm/tacenta.js";
import { documentUrl, openSocket, ready } from "./socket.js";
import type { Client } from "./index.js";

/** Create a tenant on a local server through the carriage; its API key. */
export async function signUpTenant(
  server: string,
  username: string,
  email: string,
  password: string,
): Promise<string> {
  await ready();
  const url = documentUrl(server);
  const res = await fetch(url);
  const document = await res.text();
  const handle = await TacentaHandle.connect("tct_none_yet", url, document, openSocket);
  const h = handle as unknown as {
    signUpTenant?: (u: string, e: string, p: string) => Promise<string>;
  };
  if (!h.signUpTenant) throw new Error("not a harness build of the module");
  return await h.signUpTenant(username, email, password);
}

/** How many of `client`'s sent messages are not yet confirmed. */
export async function awaitingReceipt(client: Client): Promise<number> {
  const inner = (client as unknown as { inner: { awaitingReceipt?: () => Promise<number> } }).inner;
  if (!inner.awaitingReceipt) throw new Error("not a harness build of the module");
  return await inner.awaitingReceipt();
}
