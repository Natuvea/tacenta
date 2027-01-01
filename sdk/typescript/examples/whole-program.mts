// A chat you type into: it adds this computer, shows what arrives, and sends
// each line to bob. The tests run it.

import { createInterface } from "node:readline";
import { TacentaError, Tenant, fileStateSink, touchIdStore, tpmStore, type Client, type ComputerLink } from "@tacenta/sdk";

// 1. Connect with your API key, and sign alice in on this computer. The
// password is the one she chose on her phone for her computer.
const tenant = await Tenant.connect(process.env.TACENTA_API_KEY!);
const signIn = await tenant.signInComputer("alice", process.env.TACENTA_PASSWORD!, {
  sink: fileStateSink("alice.state"),
  // Locked by this computer's security chip: a finger on a Mac, a PIN elsewhere.
  store: process.platform === "darwin"
    ? touchIdStore("alice-chip", "com.example.alice")
    : tpmStore("alice-chip", "com.example.alice", process.env.TACENTA_PIN!),
});
const alice = "client" in signIn ? signIn.client : await addedByPhone(signIn.link);

// 2. Show what arrives. Start this before you send: the friends alice
// checked on her phone come this way too. It keeps running from here on.
void showWhatArrives(alice);

// 3. Send each line you type to bob. Ctrl-D ends the chat.
console.log("Write to bob:");
let sending = Promise.resolve();
for await (const line of createInterface({ input: process.stdin })) {
  // One after another, but without waiting here: Ctrl-D must work also when
  // the network is silent and a send gets no answer.
  sending = sending.then(() => sendToBob(line));
}
// Your last lines may still be on their way: they have ten seconds.
await Promise.race([sending, new Promise((late) => setTimeout(late, 10_000).unref())]);
await alice.shutdown();

async function sendToBob(line: string) {
  try {
    await alice.send("bob", line);
  } catch (e) {
    console.log("Not sent:", (e as Error).message);
  }
}

async function showWhatArrives(client: Client) {
  try {
    for await (const item of client.messages()) {
      if (item.kind === "message") {
        // Someone wrote to you.
        console.log(item.message.from, "wrote:", item.message.content);
      } else if (item.kind === "sent") {
        // You wrote it on your phone.
        console.log("you wrote to", item.to, "on your phone:", item.content);
      } else if (item.kind === "delivered") {
        // It arrived.
        console.log("message", item.id, "arrived");
      } else if (item.kind === "unreadable") {
        // From you, or from a friend? Your address starts with your name.
        if (client.address.startsWith(item.from + "/")) {
          console.log("Some messages you sent from your phone may be missing here.");
        } else {
          console.log("A message from", item.from, "could not be read.");
        }
      }
    }
  } catch (e) {
    if (e instanceof TacentaError && e.kind === "accountDeleted") {
      // Trying again is no use. What is kept here is alice's to clear.
      console.log("This account was deleted.");
      return;
    }
    // The network was away for long, say. Wait a moment, then go on.
    console.log("Messages can't come in now:", (e as Error).message);
    setTimeout(() => void showWhatArrives(client), 5000);
  }
}

// Only the first time: the phone adds this computer.
async function addedByPhone(link: ComputerLink): Promise<Client> {
  console.log("Scan this code with the phone:", link.code);
  let numbers: string | null = null;
  for (;;) {
    if (!numbers) {
      numbers = await link.numbers();
      if (numbers) console.log(`Type ${numbers} on the phone.`);
    }
    const client = await link.finish();
    if (client) return client;
    await new Promise((wait) => setTimeout(wait, 1000));
  }
}
