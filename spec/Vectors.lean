import Tacenta.Wire
import Tacenta.Stream
import Tacenta.Session
import Tacenta.User
import Tacenta.MultiDevice

/-!
Conformance-vector extraction. `lake exe vectors envelope` and
`lake exe vectors session` print the respective vector sets as JSON on
stdout; CI regenerates both and diffs against the committed files under
`contracts/vectors/`, so the committed vectors can never drift from the
specification. The Rust test suites consume the committed files.
-/

open Tacenta.Wire Tacenta.Session

def hexDigit (n : Nat) : Char :=
  if n < 10 then Char.ofNat (48 + n) else Char.ofNat (87 + n)

def hexByte (b : UInt8) : String :=
  String.ofList [hexDigit (b.toNat / 16), hexDigit (b.toNat % 16)]

def hexBytes (bs : List UInt8) : String :=
  String.join (bs.map hexByte)

def Tacenta.Wire.Kind.name : Kind → String
  | .dm => "dm"
  | .group => "group"
  | .receipt => "receipt"

def envelopeJson (e : Envelope) : String :=
  "{\"kind\": \"" ++ e.kind.name ++ "\", \"payload\": \"" ++ hexBytes e.payload ++ "\"}"

/-! ## Envelope wire vectors -/

/-- The published sample set: every kind, plus edge-shaped payloads. -/
def envelopeSamples : List Envelope :=
  [ ⟨.dm, []⟩,
    ⟨.dm, [0x00]⟩,
    ⟨.dm, [0xff]⟩,
    ⟨.group, [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07]⟩,
    ⟨.receipt, (List.range 300).map (fun i => UInt8.ofNat (i % 256))⟩ ]

def envelopeVectorJson (e : Envelope) : String :=
  let encoded := (encode e).getD []
  "    {\"kind\": \"" ++ e.kind.name ++ "\", \"payload\": \""
    ++ hexBytes e.payload ++ "\", \"encoded\": \"" ++ hexBytes encoded ++ "\"}"

def printEnvelopeVectors : IO Unit := do
  IO.println "{"
  IO.println "  \"format\": \"envelope-v1\","
  IO.println ("  \"wire_version\": " ++ toString Tacenta.wireVersion ++ ",")
  IO.println "  \"vectors\": ["
  IO.println (String.intercalate ",\n" (envelopeSamples.map envelopeVectorJson))
  IO.println "  ]"
  IO.println "}"

/-! ## Session trace vectors -/

inductive Op where
  | append (e : Envelope)
  | ack (n : Nat)

/-- Run one op. Rejected acks leave the state untouched, exactly as in
the model (`ack?` returns `none`); the boolean records acceptance. -/
def stepOp (s : Session) : Op → Session × Bool
  | .append e => (Tacenta.Session.append e s, true)
  | .ack n =>
    match ack? n s with
    | some s' => (s', true)
    | none => (s, false)

def opJson (s : Session) (op : Op) : String :=
  match op with
  | .append e => "      {\"op\": \"append\", \"kind\": \"" ++ e.kind.name
      ++ "\", \"payload\": \"" ++ hexBytes e.payload ++ "\"}"
  | .ack n =>
    let accepted := (ack? n s).isSome
    "      {\"op\": \"ack\", \"n\": " ++ toString n
      ++ ", \"accepted\": " ++ (if accepted then "true" else "false") ++ "}"

/-- Fold a trace, emitting per-op JSON (with acceptance computed in the
pre-state) and the final session. -/
def runTrace (ops : List Op) : List String × Session :=
  ops.foldl
    (fun (acc : List String × Session) op =>
      let (lines, s) := acc
      (lines ++ [opJson s op], (stepOp s op).1))
    ([], Session.init)

def traceSamples : List (List Op) :=
  [ -- Deliver-in-order: two appends, ack the first, append another.
    [.append ⟨.dm, []⟩, .append ⟨.group, [0x00, 0x01]⟩, .ack 1,
     .append ⟨.receipt, [0xff]⟩],
    -- Fully drained log.
    [.append ⟨.dm, [0xaa]⟩, .ack 1, .append ⟨.dm, [0xbb]⟩, .ack 2],
    -- Rejected acks: not advancing (0), beyond the log (2), then valid.
    [.append ⟨.dm, [0xaa]⟩, .ack 0, .ack 2, .ack 1],
    -- The empty trace.
    [] ]

def traceJson (ops : List Op) : String :=
  let (opLines, final) := runTrace ops
  let opsBlock := if opLines.isEmpty then "" else
    "\n" ++ String.intercalate ",\n" opLines ++ "\n    "
  let pendingBlock := String.intercalate ", " ((pending final).map envelopeJson)
  "    {\"ops\": [" ++ opsBlock ++ "], \"final\": {\"cursor\": "
    ++ toString final.cursor ++ ", \"pending\": [" ++ pendingBlock ++ "]}}"

def printSessionVectors : IO Unit := do
  IO.println "{"
  IO.println "  \"format\": \"session-v1\","
  IO.println "  \"traces\": ["
  IO.println (String.intercalate ",\n" (traceSamples.map traceJson))
  IO.println "  ]"
  IO.println "}"

/-! ## User (multi-device) trace vectors -/

inductive UOp where
  | link
  | append (e : Envelope)
  | ack (d n : Nat)

/-- Run one user op. Rejected acks leave the state untouched, exactly
as in the model; the boolean records acceptance. -/
def stepUOp (u : Tacenta.User.User) : UOp → Tacenta.User.User × Bool
  | .link => (Tacenta.User.linkDevice u, true)
  | .append e => (Tacenta.User.append e u, true)
  | .ack d n =>
    match Tacenta.User.ack? d n u with
    | some u' => (u', true)
    | none => (u, false)

def uopJson (u : Tacenta.User.User) : UOp → String
  | .link => "      {\"op\": \"link\"}"
  | .append e => "      {\"op\": \"append\", \"kind\": \"" ++ e.kind.name
      ++ "\", \"payload\": \"" ++ hexBytes e.payload ++ "\"}"
  | .ack d n =>
    let accepted := (Tacenta.User.ack? d n u).isSome
    "      {\"op\": \"ack\", \"device\": " ++ toString d ++ ", \"n\": " ++ toString n
      ++ ", \"accepted\": " ++ (if accepted then "true" else "false") ++ "}"

def runUTrace (ops : List UOp) : List String × Tacenta.User.User :=
  ops.foldl
    (fun (acc : List String × Tacenta.User.User) op =>
      let (lines, u) := acc
      (lines ++ [uopJson u op], (stepUOp u op).1))
    ([], Tacenta.User.User.init)

def uTraceSamples : List (List UOp) :=
  [ -- Two devices: the second links mid-stream and starts at the tail.
    [.link, .append ⟨.dm, [0xaa]⟩, .append ⟨.group, [0xbb]⟩, .ack 0 1,
     .link, .append ⟨.receipt, [0xcc]⟩, .ack 1 3],
    -- No devices: everything is vacuously delivered.
    [.append ⟨.dm, [0xaa]⟩],
    -- Rejections: unknown device, rewind, beyond the log, then valid.
    [.link, .append ⟨.dm, [0xaa]⟩, .ack 1 1, .ack 0 0, .ack 0 2, .ack 0 1],
    -- The empty trace.
    [] ]

def uTraceJson (ops : List UOp) : String :=
  let (opLines, final) := runUTrace ops
  let opsBlock := if opLines.isEmpty then "" else
    "\n" ++ String.intercalate ",\n" opLines ++ "\n    "
  let cursorsBlock := String.intercalate ", " (final.cursors.map toString)
  let pendingBlock := String.intercalate ", "
    ((List.range final.cursors.length).map (fun d =>
      "[" ++ String.intercalate ", "
        ((Tacenta.User.devicePending final d).map envelopeJson) ++ "]"))
  "    {\"ops\": [" ++ opsBlock ++ "], \"final\": {\"cursors\": ["
    ++ cursorsBlock ++ "], \"delivered\": " ++ toString (Tacenta.User.delivered final)
    ++ ", \"pending_per_device\": [" ++ pendingBlock ++ "]}}"

def printUserVectors : IO Unit := do
  IO.println "{"
  IO.println "  \"format\": \"user-v1\","
  IO.println "  \"traces\": ["
  IO.println (String.intercalate ",\n" (uTraceSamples.map uTraceJson))
  IO.println "  ]"
  IO.println "}"

/-! ## Stream vectors -/

def streamSamples : List (List Envelope) :=
  [ [],
    [⟨.dm, [0xaa]⟩],
    [⟨.dm, []⟩, ⟨.group, [0x01, 0x02]⟩, ⟨.receipt, [0xff]⟩],
    [⟨.receipt, (List.range 300).map (fun i => UInt8.ofNat (i % 256))⟩,
     ⟨.dm, [0x00]⟩] ]

def streamVectorJson (es : List Envelope) : String :=
  let encoded := (encodeStream es).getD []
  "    {\"envelopes\": [" ++ String.intercalate ", " (es.map envelopeJson)
    ++ "], \"encoded\": \"" ++ hexBytes encoded ++ "\"}"

def printStreamVectors : IO Unit := do
  IO.println "{"
  IO.println "  \"format\": \"stream-v1\","
  IO.println "  \"streams\": ["
  IO.println (String.intercalate ",\n" (streamSamples.map streamVectorJson))
  IO.println "  ]"
  IO.println "}"


/-! ## Contact (device-list) trace vectors

Each trace starts from a person's check of a list at a clock, then feeds
events through `Tacenta.MultiDevice.step`. Every event records whether it
was accepted (or the refusal), and the contact afterwards. Keys and
signatures are abstract here: a signature names its signer key id and the
message it covers, and a runner signs that message's canonical encoding
with the key it derives for that id. `talks` lists, after each event, which
devices the contact talks with at the given probe clocks. -/

namespace ContactVectors
open Tacenta.MultiDevice

def roleJson : Role → String
  | .phone => "\"phone\""
  | .computer => "\"computer\""

def bodyJson (b : ListBody) : String :=
  "{\"deployment\": " ++ toString b.deployment ++ ", \"account\": " ++ toString b.account
    ++ ", \"user\": " ++ toString b.user ++ ", \"version\": " ++ toString b.version
    ++ ", \"issued\": " ++ toString b.issued ++ ", \"account_key\": " ++ toString b.accountKey
    ++ ", \"recovery\": " ++ toString b.recovery ++ ", \"devices\": ["
    ++ String.intercalate ", " (b.devices.map fun d =>
        "{\"ident\": " ++ toString d.ident ++ ", \"role\": " ++ roleJson d.role ++ "}")
    ++ "]}"

def handoverBodyJson (h : HandoverBody) : String :=
  "{\"deployment\": " ++ toString h.deployment ++ ", \"account\": " ++ toString h.account
    ++ ", \"user\": " ++ toString h.user ++ ", \"old_key\": " ++ toString h.oldKey
    ++ ", \"new_key\": " ++ toString h.newKey ++ ", \"new_list\": " ++ bodyJson h.newList ++ "}"

def recoverBodyJson (r : RecoverBody) : String :=
  "{\"deployment\": " ++ toString r.deployment ++ ", \"account\": " ++ toString r.account
    ++ ", \"user\": " ++ toString r.user ++ ", \"old_key\": " ++ toString r.oldKey
    ++ ", \"new_list\": " ++ bodyJson r.newList ++ "}"

def msgJson : Msg → String
  | .list b => "{\"label\": \"list\", \"body\": " ++ bodyJson b ++ "}"
  | .handover h => "{\"label\": \"handover\", \"body\": " ++ handoverBodyJson h ++ "}"
  | .recover r => "{\"label\": \"recover\", \"body\": " ++ recoverBodyJson r ++ "}"
  | .rotate b => "{\"label\": \"rotate\", \"body\": " ++ bodyJson b ++ "}"

def sigJson (s : Sig) : String :=
  "{\"signer\": " ++ toString s.signer ++ ", \"msg\": " ++ msgJson s.msg ++ "}"

def listJson (l : SignedList) : String :=
  "{\"body\": " ++ bodyJson l.body ++ ", \"sig\": " ++ sigJson l.sig ++ "}"

def refusalName : Refusal → String
  | .otherAccount => "otherAccount" | .badShape => "badShape"
  | .versionOutOfRange => "versionOutOfRange" | .staleVersion => "staleVersion"
  | .badListSignature => "badListSignature" | .badRotate => "badRotate"
  | .unknownKey => "unknownKey" | .badRecover => "badRecover"
  | .handoverUnchecked => "handoverUnchecked" | .badHandover => "badHandover"
  | .recoveryChanged => "recoveryChanged" | .fromComputer => "fromComputer"
  | .noComputer => "noComputer" | .badAuthorisation => "badAuthorisation"
  | .computerInRecovery => "computerInRecovery"

def eventJson : Event → String
  | .list l rot clk => "{\"event\": \"list\", \"clock\": " ++ toString clk ++ ", \"list\": "
      ++ listJson l ++ ", \"rotate\": " ++ (match rot with | some s => sigJson s | none => "null") ++ "}"
  | .handover l h clk => "{\"event\": \"handover\", \"clock\": " ++ toString clk ++ ", \"list\": "
      ++ listJson l ++ ", \"handover\": {\"body\": " ++ handoverBodyJson h.body
      ++ ", \"acc_sig\": " ++ sigJson h.accSig ++ ", \"rec_sig\": " ++ sigJson h.recSig ++ "}}"
  | .recover l r clk => "{\"event\": \"recover\", \"clock\": " ++ toString clk ++ ", \"list\": "
      ++ listJson l ++ ", \"recover\": {\"body\": " ++ recoverBodyJson r.body
      ++ ", \"sig\": " ++ sigJson r.sig ++ "}}"
  | .check l clk => "{\"event\": \"check\", \"clock\": " ++ toString clk ++ ", \"list\": " ++ listJson l ++ "}"

def statusName : Status → String
  | .ok => "ok" | .held => "held"

/-- Devices this contact talks with at each probe clock. -/
def talksJson (c : Contact) (probes : List Clock) (devs : List Ident) : String :=
  "[" ++ String.intercalate ", " (probes.map fun t =>
    "{\"clock\": " ++ toString t ++ ", \"devices\": ["
      ++ String.intercalate ", " ((devs.filter fun d => talksWith c t d).map toString) ++ "]}") ++ "]"

def contactJson (c : Contact) (probes : List Clock) (devs : List Ident) : String :=
  "{\"account_key\": " ++ toString c.accountKey ++ ", \"recovery\": " ++ toString c.recovery
    ++ ", \"held_version\": " ++ toString c.held.body.version
    ++ ", \"rec_issued\": " ++ toString c.recIssued ++ ", \"received_at\": " ++ toString c.receivedAt
    ++ ", \"status\": \"" ++ statusName c.status ++ "\", \"pending_version\": "
    ++ (match c.pending with | some l => toString l.body.version | none => "null")
    ++ ", \"talks\": " ++ talksJson c probes devs ++ "}"

/-! Fixtures: deployment 1, account 7, user 3. Keys: 10 and 11 are account
keys, 20 and 21 recovery keys, 99 an attacker's. Devices: 100 the phone,
101 the next phone, 200 a computer, 666 the attacker's. -/

def dev (i : Ident) (r : Role) : Device := ⟨i, r⟩

def body (v issued ak rk : Nat) (ds : List Device) : ListBody :=
  { deployment := 1, account := 7, user := 3, version := v, issued := issued,
    accountKey := ak, recovery := rk, devices := ds }

def signed (b : ListBody) (k : KeyId) : SignedList := ⟨b, ⟨k, .list b⟩⟩
def own (b : ListBody) : SignedList := signed b b.accountKey

def phoneOnly (v t : Nat) : ListBody := body v t 10 20 [dev 100 .phone]
def withComputer (v t : Nat) : ListBody := body v t 10 20 [dev 100 .phone, dev 200 .computer]

def handover (newB : ListBody) (accK recK : KeyId) : Handover :=
  let hb : HandoverBody := { deployment := 1, account := 7, user := 3, oldKey := 10,
                             newKey := newB.accountKey, newList := newB }
  ⟨hb, ⟨accK, .handover hb⟩, ⟨recK, .handover hb⟩⟩

def recover (newB : ListBody) (oldKey recK : KeyId) : Recover :=
  let rb : RecoverBody := { deployment := 1, account := 7, user := 3, oldKey := oldKey,
                            newList := newB }
  ⟨rb, ⟨recK, .recover rb⟩⟩

def day : Nat := 24 * 60

structure Trace where
  name : String
  start : SignedList
  startClock : Clock
  events : List Event
  probes : List Clock

def devs : List Ident := [100, 101, 200, 666]

def samples : List Trace :=
  [ ⟨"computer lapses 14 days after the list was received", own (withComputer 1 0), 0,
      [], [0, lapse - 1, lapse]⟩,
    ⟨"a list dated far ahead is clamped to the contact's clock", own (phoneOnly 1 0), 0,
      [.list (own (withComputer 2 (100 * day))) none day], [day, day + lapse - 1, day + lapse]⟩,
    ⟨"renewal extends the window; a replay of the same or an older list is stale",
      own (withComputer 1 0), 0,
      [.list (own (withComputer 2 (7 * day))) none (7 * day),
       .list (own (withComputer 2 (7 * day))) none (8 * day),
       .list (own (withComputer 1 0)) none (8 * day)], [13 * day, 20 * day, 21 * day]⟩,
    ⟨"removal stops the computer at once", own (withComputer 1 0), 0,
      [.list (own (phoneOnly 2 day)) none day], [day]⟩,
    ⟨"refusals: other account, bad shape, wrong signer, unknown key", own (phoneOnly 1 0), 0,
      [.list (own { phoneOnly 2 0 with user := 4 }) none 1,
       .list (own (body 2 0 10 20 [dev 100 .phone, dev 101 .phone])) none 1,
       .list (signed (phoneOnly 2 0) 99) none 1,
       .list (own (body 2 0 99 20 [dev 666 .phone])) none 1,
       .list (own (body (maxVersion + 1) 0 10 20 [dev 100 .phone])) none 1], [1]⟩,
    ⟨"a new recovery key needs the held one's rotation signature", own (phoneOnly 1 0), 0,
      [.list (own (body 2 0 10 21 [dev 100 .phone])) none 1,
       .list (own (body 2 0 10 21 [dev 100 .phone])) (some ⟨99, .rotate (body 2 0 10 21 [dev 100 .phone])⟩) 2,
       .list (own (body 2 0 10 21 [dev 100 .phone])) (some ⟨20, .rotate (body 2 0 10 21 [dev 100 .phone])⟩) 3], [3]⟩,
    ⟨"handover needs both held keys and keeps the recovery key", own (phoneOnly 5 0), 0,
      [.handover (own (body 1 day 11 20 [dev 101 .phone])) (handover (body 1 day 11 20 [dev 101 .phone]) 10 99) day,
       .handover (own (body 1 day 11 20 [dev 101 .phone])) (handover (body 1 day 11 20 [dev 101 .phone]) 99 20) day,
       .handover (own (body 1 day 11 21 [dev 101 .phone])) (handover (body 1 day 11 21 [dev 101 .phone]) 10 20) day,
       .handover (own (body 1 day 11 20 [dev 101 .phone])) (handover (body 1 day 11 20 [dev 101 .phone]) 10 20) day],
      [day]⟩,
    ⟨"recovery holds the contact until a check", own (phoneOnly 3 0), 0,
      [.recover (own (body 1 day 11 20 [dev 101 .phone])) (recover (body 1 day 11 20 [dev 101 .phone]) 10 99) day,
       .recover (own (body 2 day 11 20 [dev 101 .phone])) (recover (body 2 day 11 20 [dev 101 .phone]) 10 20) day,
       .recover (own (body 1 day 11 20 [dev 101 .phone])) (recover (body 1 day 11 20 [dev 101 .phone]) 10 20) day,
       .list (own (body 4 day 10 20 [dev 100 .phone])) none (day + 1),
       .check (own (body 1 day 11 20 [dev 101 .phone])) (2 * day)],
      [day + 1, 2 * day]⟩,
    ⟨"a recovery naming another old key is ignored", own (phoneOnly 3 0), 0,
      [.recover (own (body 1 day 11 20 [dev 101 .phone])) (recover (body 1 day 11 20 [dev 101 .phone]) 12 20) day],
      [day]⟩,
    ⟨"a rotation during a hold drops the pending list", own (phoneOnly 3 0), 0,
      [.recover (own (body 1 day 11 20 [dev 101 .phone])) (recover (body 1 day 11 20 [dev 101 .phone]) 10 20) day,
       .list (own (body 4 day 10 21 [dev 100 .phone])) (some ⟨20, .rotate (body 4 day 10 21 [dev 100 .phone])⟩) (day + 1)],
      [day + 1]⟩ ]

def traceJson (t : Trace) : String :=
  let c0 := Contact.ofCheck t.start t.startClock
  let (lines, final) := t.events.foldl
    (fun (acc : List String × Contact) e =>
      let (ls, c) := acc
      let (res, c') := match step c e with
        | .ok c' => ("\"accepted\"", c')
        | .error r => ("\"" ++ refusalName r ++ "\"", c)
      (ls ++ ["      {\"input\": " ++ eventJson e ++ ", \"result\": " ++ res
               ++ ", \"after\": " ++ contactJson c' t.probes devs ++ "}"], c'))
    ([], c0)
  let evBlock := if lines.isEmpty then "" else "\n" ++ String.intercalate ",\n" lines ++ "\n    "
  "    {\"name\": \"" ++ t.name ++ "\", \"start\": {\"check\": " ++ listJson t.start
    ++ ", \"clock\": " ++ toString t.startClock ++ ", \"contact\": "
    ++ contactJson c0 t.probes devs ++ "}, \"events\": [" ++ evBlock ++ "], \"final\": "
    ++ contactJson final t.probes devs ++ "}"

def print : IO Unit := do
  IO.println "{"
  IO.println "  \"format\": \"contact-v1\","
  IO.println ("  \"lapse_minutes\": " ++ toString lapse ++ ",")
  IO.println "  \"traces\": ["
  IO.println (String.intercalate ",\n" (samples.map traceJson))
  IO.println "  ]"
  IO.println "}"

end ContactVectors

def main (args : List String) : IO UInt32 := do
  match args with
  | ["envelope"] => printEnvelopeVectors; return 0
  | ["session"] => printSessionVectors; return 0
  | ["user"] => printUserVectors; return 0
  | ["stream"] => printStreamVectors; return 0
  | ["contact"] => ContactVectors.print; return 0
  | _ =>
    IO.eprintln "usage: vectors (envelope|session|user|stream|contact)"
    return 1
