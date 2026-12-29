#!/usr/bin/env bash
# Use the npm package the way a developer outside this repository does:
# install the tarball in an empty folder, type-check the README's example
# against it, and run a small program that reaches the WebAssembly module.
#
#   tooling/outside/npm.sh <tacenta-sdk-x.y.z.tgz>
#
# It needs no account and talks only to a stand-in server on this computer.
# npm fetches the TypeScript compiler and Node's types from the registry.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
tgz=${1:?the tarball npm pack wrote}
tgz="$(cd "$(dirname "$tgz")" && pwd)/$(basename "$tgz")"

names=$(tar -tzf "$tgz")
for f in LICENSE NOTICE THIRD_PARTY_NOTICES README.md dist/index.js dist/index.d.ts wasm/tacenta_bg.wasm; do
  grep -qx "package/$f" <<<"$names" || { echo "outside npm: $f is not in the tarball" >&2; exit 1; }
done
if grep -iE 'harness|test|conformance|/src/|\.map$' <<<"$names"; then
  echo "outside npm: the files above do not belong in the tarball" >&2; exit 1
fi
# Exactly the files package.json names, one by one, and the two npm adds.
want=$(node -p '["package.json", "README.md", ...require(process.argv[1]).files].map((f) => "package/" + f).join("\n")' \
  "$root/sdk/typescript/package.json" | LC_ALL=C sort)
diff <(echo "$want") <(LC_ALL=C sort <<<"$names") \
  || { echo "outside npm: the tarball (>) is not what package.json names (<)" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
npm init -y >/dev/null
npm install --silent --no-audit --no-fund "$tgz" typescript@5 @types/node@22

# The README's example, as a developer copies it. The key and the password are
# the two things it leaves to them.
{ echo 'declare const apiKey: string, password: string;'
  awk '/^```ts$/ && !done { on=1; next } /^```$/ && on { on=0; done=1 } on' "$root/sdk/typescript/README.md"
} > chat.mts
grep -q signInComputer chat.mts || { echo "outside npm: the README's example was not found" >&2; exit 1; }

cat > program.mts <<'TS'
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { ERROR_KINDS, TacentaError, Tenant } from "@tacenta/sdk";

// A server that says where its services are, and refuses every one of them.
const server = createServer((_, res) => {
  const port = (server.address() as AddressInfo).port;
  const at = `127.0.0.1:${port}`;
  res.end(JSON.stringify({ version: 1, server_name: "127.0.0.1", directory: at, relay: at,
    accounts: at, provisioning: at, tls: "none", ws: `ws://${at}/v1/ws` }));
});
await new Promise<void>((ready) => server.listen(0, "127.0.0.1", ready));
const tenant = await Tenant.connect("tct_" + "0".repeat(64), `127.0.0.1:${(server.address() as AddressInfo).port}`);
try {
  await tenant.signInComputer("alice", "a password nobody uses");
  throw new Error("a sign-in with no server behind it succeeded");
} catch (e) {
  if (!(e instanceof TacentaError) || e.kind !== "network") throw e;
}
server.close();
console.log(`outside npm: the program ran (${ERROR_KINDS.length} error kinds known)`);
TS

# No skipLibCheck: the package's own types are checked too.
npx --no-install tsc --noEmit --strict --target es2022 \
  --module nodenext --types node chat.mts program.mts
echo "outside npm: the README's example and the program type-check"
npx --no-install tsc --strict --target es2022 \
  --module nodenext --types node program.mts
node program.mjs
