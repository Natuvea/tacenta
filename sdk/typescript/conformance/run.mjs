#!/usr/bin/env node
// The TypeScript head's conformance run (decision 0090, choice 6): the
// conversation in conversation.mjs against the server TACENTA_SERVER names
// (hosted Tacenta by default), printing a transcript a reader can check
// line by line. Exit status is the verdict. Not a unit test, and not under
// test/ so the test runner does not pick it up: it needs a real tenant.
//
//   TACENTA_API_KEY=tct_... node conformance/run.mjs
//   TACENTA_SERVER=localhost:4780 ...

import { Tenant, DEFAULT_SERVER } from "../dist/index.js";
import { conversation } from "./conversation.mjs";

const apiKey = process.env.TACENTA_API_KEY;
const server = process.env.TACENTA_SERVER ?? DEFAULT_SERVER;
if (!apiKey) {
  console.error("TACENTA_API_KEY is not set");
  process.exit(2);
}

const started = Date.now();
const log = (line) => console.log(`${String(Date.now() - started).padStart(6)}ms  ${line}`);

try {
  log(`server ${server}`);
  const tenant = await Tenant.connect(apiKey, server);
  await conversation(tenant, log);
  log("PASS");
  // The clients' sockets stay open and would keep the event loop alive.
  process.exit(0);
} catch (e) {
  log(`FAIL ${e instanceof Error ? e.message : String(e)}`);
  process.exit(1);
}
