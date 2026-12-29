/-!
# Multi-device: the device list and the contacts that hold it

An account's device list, the contacts that hold it, and the steps that change
either.

The design model of decision record 0162 (accepted). Its contact rules are
implemented in `crates/tacenta-devicelist`, which replays the traces
`lake exe vectors contact` prints; no shipped code uses them yet.

An account has one **account key**, held by its phone, which alone signs the
account's **device list**: exactly one phone and at most one computer. A
**recovery key**, derived from the account's recovery words and never held by
a device, authorises a **handover** to a new phone (with the old phone's
account key) and a **recovery** (alone), and signs any change of itself
(**rotation**).

A **contact** has checked the account key with the person. Then:
- under the held key it accepts only a higher version, up to `maxVersion`;
  a list at the maximum freezes that key;
- a new account key is adopted only by a person's check, or by a handover
  signed by both held keys whose list keeps the held recovery key; either
  adopts the new key's list at whatever version it carries, because versions
  count per account key;
- a new key with a recovery signed by the held recovery key and naming the
  held account key puts the contact on **hold**; the recovered list is the new
  key's first (version 1), has the right shape and keeps the held recovery
  key. During a hold, lists under the held key (rotations included) are still
  accepted and the contact stays held; a rotation drops the pending list,
  and a later valid recovery replaces it;
- any other new key is ignored and changes nothing; so is a handover the
  contact cannot check (one whose recovery signature is not by the held
  recovery key, as after a card change the contact missed).
A computer is signed in at a contact only while the contact's own clock is
before the recorded issued time of the newest list naming it plus 14 days
(the **lapse**); the recorded time is clamped to the contact's clock at
receipt.

Keys and signatures are opaque: a key is an identifier, and a signature is
valid under a key exactly when that key made it over that message. Nothing
here models the signature scheme, encodings or hashes; a list's hash is the
list body itself. Clocks are natural numbers in minutes.

Steps (each returns `Except Refusal`; a refusal changes nothing):
1. accept a list (`acceptList`);
2. computer signed in (`computerOn`, a query);
3. handover (`acceptHandover`);
4. recovery (`acceptRecover`): hold until `check`;
5. records move from the phone only (`deviceStep`);
6. rotation of the recovery key (inside `acceptList`).
The server's own checks (`serverStep`) are defence in depth; nothing a contact
decides depends on them.
-/

namespace Tacenta.MultiDevice

/-- An opaque key identifier (account key or recovery key). -/
abbrev KeyId := Nat
/-- An opaque device identity. -/
abbrev Ident := Nat
/-- A clock reading in minutes. Each device reads its own. -/
abbrev Clock := Nat

/-- The lapse: 14 days, in minutes. -/
def lapse : Clock := 14 * 24 * 60

/-- Versions are unsigned 64-bit. -/
def maxVersion : Nat := 2 ^ 64 - 1

inductive Role where
  | phone
  | computer
  deriving DecidableEq, Repr

structure Device where
  ident : Ident
  role : Role
  deriving DecidableEq, Repr

/-- The body of a device list: what the account key signs. -/
structure ListBody where
  deployment : Nat
  account : Nat
  user : Nat
  /-- One more for every list this account key signs; counted per key. -/
  version : Nat
  /-- The signer's clock when it signed. Also the computer's renewal time. -/
  issued : Clock
  accountKey : KeyId
  recovery : KeyId
  devices : List Device
  deriving DecidableEq, Repr

def ListBody.phones (b : ListBody) : List Ident :=
  (b.devices.filter fun d => d.role = .phone).map (·.ident)

def ListBody.computers (b : ListBody) : List Ident :=
  (b.devices.filter fun d => d.role = .computer).map (·.ident)

/-- The list's shape: exactly one phone and at most one computer. -/
def Shaped (b : ListBody) : Prop := b.phones.length = 1 ∧ b.computers.length ≤ 1

instance (b : ListBody) : Decidable (Shaped b) := inferInstanceAs (Decidable (_ ∧ _))

/-- A handover: old account key to new, naming the new list. Signed by the old
account key and by the recovery key. -/
structure HandoverBody where
  deployment : Nat
  account : Nat
  user : Nat
  oldKey : KeyId
  newKey : KeyId
  newList : ListBody
  deriving DecidableEq, Repr

/-- A recovery: signed by the recovery key alone. -/
structure RecoverBody where
  deployment : Nat
  account : Nat
  user : Nat
  oldKey : KeyId
  newList : ListBody
  deriving DecidableEq, Repr

/-- What is signed. The constructor is the label, so a signature under one
label is never valid under another. -/
inductive Msg where
  | list (b : ListBody)
  | handover (h : HandoverBody)
  | recover (r : RecoverBody)
  | rotate (b : ListBody)
  deriving DecidableEq, Repr

/-- An abstract signature: who made it, over what. -/
structure Sig where
  signer : KeyId
  msg : Msg
  deriving DecidableEq, Repr

/-- A signature is valid under `k` over `m` exactly when `k` made it over `m`. -/
def Sig.Valid (k : KeyId) (m : Msg) (s : Sig) : Prop := s.signer = k ∧ s.msg = m

instance (k : KeyId) (m : Msg) (s : Sig) : Decidable (s.Valid k m) :=
  inferInstanceAs (Decidable (_ ∧ _))

structure SignedList where
  body : ListBody
  sig : Sig
  deriving DecidableEq, Repr

/-- Signed by the account key the list itself names. Anyone can make one. -/
def SignedList.SelfSigned (l : SignedList) : Prop :=
  l.sig.Valid l.body.accountKey (.list l.body)

instance (l : SignedList) : Decidable l.SelfSigned :=
  inferInstanceAs (Decidable (Sig.Valid _ _ _))

structure Handover where
  body : HandoverBody
  /-- By the old account key. -/
  accSig : Sig
  /-- By the recovery key. -/
  recSig : Sig
  deriving DecidableEq, Repr

structure Recover where
  body : RecoverBody
  sig : Sig
  deriving DecidableEq, Repr

/-! ## The contact -/

inductive Status where
  /-- Sending and receiving as the held list allows. -/
  | ok
  /-- A recovery arrived: nothing is sent to the account and nothing new from
  it is shown until a person checks (or a valid handover arrives). -/
  | held
  deriving DecidableEq, Repr

/-- What a contact holds for one checked account. -/
structure Contact where
  deployment : Nat
  account : Nat
  user : Nat
  accountKey : KeyId
  recovery : KeyId
  /-- The newest list accepted under the held key. -/
  held : SignedList
  /-- `min (held issued, own clock at receipt)`. -/
  recIssued : Clock
  /-- Own clock when `held` was accepted. -/
  receivedAt : Clock
  status : Status
  /-- The recovered list that put the contact on hold. -/
  pending : Option SignedList
  deriving DecidableEq, Repr

inductive Refusal where
  /-- Another deployment, account id or user. -/
  | otherAccount
  /-- Not exactly one phone and at most one computer. -/
  | badShape
  /-- Version above `maxVersion`. -/
  | versionOutOfRange
  /-- Under the held key, a version not above the held one. -/
  | staleVersion
  /-- The list's signature is not valid under the key it must be. -/
  | badListSignature
  /-- A new recovery key without a rotation signature by the held one. -/
  | badRotate
  /-- A new account key without a valid handover or recovery: ignored. -/
  | unknownKey
  /-- A recovery not signed by the held recovery key: ignored. -/
  | badRecover
  /-- A handover whose recovery signature is not by the held recovery key:
  the contact cannot check it (for example after a card change it missed)
  and stays as it was. Distinct from a hold. -/
  | handoverUnchecked
  /-- A handover not signed by the held account key, or not naming the held
  key, the list's key and the list, or naming the held key as the new one. -/
  | badHandover
  /-- A handover or recovered list must keep the held recovery key. -/
  | recoveryChanged
  /-- A step a computer may not take. -/
  | fromComputer
  /-- No computer is listed. -/
  | noComputer
  /-- Server: the handover or recovery does not verify. -/
  | badAuthorisation
  /-- Server: a recovered list names a computer. -/
  | computerInRecovery
  deriving DecidableEq, Repr

/-- Same deployment, account id and user as checked. -/
def SameAccount (c : Contact) (b : ListBody) : Prop :=
  b.deployment = c.deployment ∧ b.account = c.account ∧ b.user = c.user

instance (c : Contact) (b : ListBody) : Decidable (SameAccount c b) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _))

/-- Install a list: its keys become the held ones, its issued time is clamped
to the contact's clock. Status and pending are kept. -/
def install (c : Contact) (l : SignedList) (clk : Clock) : Contact :=
  { c with accountKey := l.body.accountKey, recovery := l.body.recovery, held := l,
           recIssued := min l.body.issued clk, receivedAt := clk }

/-- A contact made by a person's check of `l` at clock `clk`. -/
def Contact.ofCheck (l : SignedList) (clk : Clock) : Contact :=
  { deployment := l.body.deployment, account := l.body.account, user := l.body.user,
    accountKey := l.body.accountKey, recovery := l.body.recovery, held := l,
    recIssued := min l.body.issued clk, receivedAt := clk, status := .ok, pending := none }

/-- Steps 1 and 6. A list under the held key with a higher version is
accepted; a new recovery key needs a rotation signature by the held one. A
list under any other key is ignored. The status is kept, so a hold stays a
hold; a rotation drops any pending recovered list (it named the replaced
recovery key), and the contact stays held until a check or a new valid
recovery. -/
def acceptList (c : Contact) (l : SignedList) (rot : Option Sig) (clk : Clock) :
    Except Refusal Contact :=
  if ¬ SameAccount c l.body then .error .otherAccount
  else if ¬ Shaped l.body then .error .badShape
  else if maxVersion < l.body.version then .error .versionOutOfRange
  else if l.body.accountKey ≠ c.accountKey then .error .unknownKey
  else if l.body.version ≤ c.held.body.version then .error .staleVersion
  else if ¬ l.sig.Valid c.accountKey (.list l.body) then .error .badListSignature
  else if l.body.recovery = c.recovery then .ok (install c l clk)
  else match rot with
    | some s => if s.Valid c.recovery (.rotate l.body)
                then .ok { install c l clk with pending := none }
                else .error .badRotate
    | none => .error .badRotate

/-- A handover is valid at a contact when both held keys signed it and it
names the held account key, the list's account key and the list. -/
def HandoverValid (c : Contact) (l : SignedList) (h : Handover) : Prop :=
  h.body.deployment = c.deployment ∧ h.body.account = c.account ∧ h.body.user = c.user ∧
  h.body.oldKey = c.accountKey ∧ h.body.newKey = l.body.accountKey ∧ h.body.newList = l.body ∧
  h.accSig.Valid c.accountKey (.handover h.body) ∧ h.recSig.Valid c.recovery (.handover h.body)

instance (c : Contact) (l : SignedList) (h : Handover) : Decidable (HandoverValid c l h) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _))

/-- Step 3. A valid handover to a new key, whose list keeps the held recovery
key, installs that list at whatever version it carries and clears a hold.
One whose recovery signature is not by the held recovery key cannot be
checked and is refused; so is every other invalid one. -/
def acceptHandover (c : Contact) (l : SignedList) (h : Handover) (clk : Clock) :
    Except Refusal Contact :=
  if ¬ SameAccount c l.body then .error .otherAccount
  else if ¬ Shaped l.body then .error .badShape
  else if maxVersion < l.body.version then .error .versionOutOfRange
  else if ¬ h.recSig.Valid c.recovery (.handover h.body) then .error .handoverUnchecked
  else if ¬ HandoverValid c l h then .error .badHandover
  else if l.body.accountKey = c.accountKey then .error .badHandover
  else if ¬ l.SelfSigned then .error .badListSignature
  else if l.body.recovery ≠ c.recovery then .error .recoveryChanged
  else .ok { install c l clk with status := .ok, pending := none }

/-- A recovery is valid at a contact when the held recovery key signed it and
it names the held account key and the list. -/
def RecoverValid (c : Contact) (l : SignedList) (r : Recover) : Prop :=
  r.body.deployment = c.deployment ∧ r.body.account = c.account ∧ r.body.user = c.user ∧
  r.body.oldKey = c.accountKey ∧ r.body.newList = l.body ∧
  r.sig.Valid c.recovery (.recover r.body)

instance (c : Contact) (l : SignedList) (r : Recover) : Decidable (RecoverValid c l r) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _))

/-- Step 4. A recovered list under the held key is only a list. One under a
new key, with a recovery valid under the held recovery key (so naming the held
account key: a replay of an older recovery is ignored), puts the contact on
hold, replacing any pending list. The recovered list is checked like a held
one: right shape, the held recovery key kept, and it is the new key's first
list (version 1); its version is not compared with the held key's. -/
def acceptRecover (c : Contact) (l : SignedList) (r : Recover) (clk : Clock) :
    Except Refusal Contact :=
  if l.body.accountKey = c.accountKey then acceptList c l none clk
  else if ¬ SameAccount c l.body then .error .otherAccount
  else if ¬ Shaped l.body then .error .badShape
  else if ¬ RecoverValid c l r then .error .badRecover
  else if l.body.version ≠ 1 then .error .badRecover
  else if l.body.recovery ≠ c.recovery then .error .recoveryChanged
  else if ¬ l.SelfSigned then .error .badListSignature
  else .ok { c with status := .held, pending := some l }

/-- A person's check (scan, or six digits on a call) of the list `l`. It adopts
`l` at whatever version it carries: the person is the authority here. -/
def check (c : Contact) (l : SignedList) (clk : Clock) : Except Refusal Contact :=
  if ¬ SameAccount c l.body then .error .otherAccount
  else if ¬ Shaped l.body then .error .badShape
  else if maxVersion < l.body.version then .error .versionOutOfRange
  else if ¬ l.SelfSigned then .error .badListSignature
  else .ok { install c l clk with status := .ok, pending := none }

/-- What can happen at a contact. Everything but `check` arrives through the
server, which may also drop, delay, reorder and replay. -/
inductive Event where
  | list (l : SignedList) (rotate : Option Sig) (clock : Clock)
  | handover (l : SignedList) (h : Handover) (clock : Clock)
  | recover (l : SignedList) (r : Recover) (clock : Clock)
  | check (l : SignedList) (clock : Clock)
  deriving Repr

/-- Delivered by the server (not a person's check). -/
def Event.FromServer : Event → Prop
  | .check .. => False
  | _ => True

/-- The list an event carries. -/
def Event.list? : Event → SignedList
  | .list l .. | .handover l .. | .recover l .. | .check l .. => l

/-- The contact's own clock when the event arrives. -/
def Event.clock : Event → Clock
  | .list _ _ t | .handover _ _ t | .recover _ _ t | .check _ t => t

def step (c : Contact) : Event → Except Refusal Contact
  | .list l rot clk => acceptList c l rot clk
  | .handover l h clk => acceptHandover c l h clk
  | .recover l r clk => acceptRecover c l r clk
  | .check l clk => check c l clk

/-- A refused event leaves the contact as it was. -/
def apply (c : Contact) (e : Event) : Contact :=
  match step c e with
  | .ok c' => c'
  | .error _ => c

/-- Any sequence of events, refused ones included. -/
def run (c : Contact) (evs : List Event) : Contact := evs.foldl apply c

/-- Step 2: the computer `d` is signed in at this contact at its own clock
`clk`. The phone never lapses. -/
def computerOn (c : Contact) (clk : Clock) (d : Ident) : Bool :=
  decide (c.status = .ok ∧ d ∈ c.held.body.computers ∧ clk < c.recIssued + lapse)

/-- The contact sends to, and accepts from, device `d` at clock `clk`. -/
def talksWith (c : Contact) (clk : Clock) (d : Ident) : Bool :=
  decide (c.status = .ok ∧ d ∈ c.held.body.phones) || computerOn c clk d

/-! ## The account's own devices: where records live (step 5) -/

/-- A contact record: what a device holds for one checked account. -/
abbrev Record := Contact

structure Devices where
  phone : Ident
  computer : Option Ident
  phoneRecords : List Record
  computerRecords : List Record

inductive DeviceEvent where
  /-- The phone makes or replaces a record (after a check). -/
  | phoneRecord (r : Record)
  /-- The phone copies its records to its computer over their session. -/
  | phoneToComputer
  /-- The phone links a computer, replacing any; the new one holds nothing. -/
  | linkComputer (d : Ident)
  /-- Handover: the old phone's records move to the new phone. -/
  | handover (newPhone : Ident)
  /-- A computer making or changing a record. -/
  | computerRecord (r : Record)
  /-- A computer sending records anywhere. -/
  | computerSends
  deriving Repr

def deviceStep (s : Devices) : DeviceEvent → Except Refusal Devices
  | .phoneRecord r =>
      .ok { s with phoneRecords := r :: s.phoneRecords.filter (·.account ≠ r.account) }
  | .phoneToComputer =>
      match s.computer with
      | some _ => .ok { s with computerRecords := s.phoneRecords }
      | none => .error .noComputer
  | .linkComputer d => .ok { s with computer := some d, computerRecords := [] }
  | .handover p => .ok { s with phone := p }
  | .computerRecord _ => .error .fromComputer
  | .computerSends => .error .fromComputer

def deviceApply (s : Devices) (e : DeviceEvent) : Devices :=
  match deviceStep s e with
  | .ok s' => s'
  | .error _ => s

def deviceRun (s : Devices) (evs : List DeviceEvent) : Devices := evs.foldl deviceApply s

/-! ## The server's checks (defence in depth) -/

/-- The server holds the account's current list. -/
structure Server where
  current : SignedList
  deriving Repr

inductive ServerEvent where
  | publish (l : SignedList) (rotate : Option Sig)
  | handover (l : SignedList) (h : Handover)
  | recover (l : SignedList) (r : Recover)
  deriving Repr

/-- Same account, well formed. -/
def ServerAdmits (cur l : ListBody) : Prop :=
  l.deployment = cur.deployment ∧ l.account = cur.account ∧ l.user = cur.user ∧
  Shaped l ∧ l.version ≤ maxVersion

instance (cur l : ListBody) : Decidable (ServerAdmits cur l) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _ ∧ _))

def serverStep (s : Server) : ServerEvent → Except Refusal Server
  | .publish l rot =>
      let cur := s.current.body
      if ¬ ServerAdmits cur l.body then .error .badShape
      else if l.body.accountKey ≠ cur.accountKey then .error .unknownKey
      else if l.body.version ≤ cur.version then .error .staleVersion
      else if ¬ l.sig.Valid cur.accountKey (.list l.body) then .error .badListSignature
      else if l.body.recovery = cur.recovery then .ok { current := l }
      else match rot with
        | some r => if r.Valid cur.recovery (.rotate l.body) then .ok { current := l }
                    else .error .badRotate
        | none => .error .badRotate
  | .handover l h =>
      let cur := s.current.body
      if ¬ ServerAdmits cur l.body then .error .badShape
      else if ¬ l.SelfSigned then .error .badListSignature
      else if l.body.recovery ≠ cur.recovery then .error .recoveryChanged
      else if h.body.oldKey = cur.accountKey ∧ h.body.newKey = l.body.accountKey ∧
              l.body.accountKey ≠ cur.accountKey ∧ h.body.newList = l.body ∧
              h.accSig.Valid cur.accountKey (.handover h.body) ∧
              h.recSig.Valid cur.recovery (.handover h.body)
        then .ok { current := l }
      else .error .badAuthorisation
  | .recover l r =>
      let cur := s.current.body
      if ¬ ServerAdmits cur l.body then .error .badShape
      else if ¬ l.SelfSigned then .error .badListSignature
      else if l.body.recovery ≠ cur.recovery then .error .badAuthorisation
      else if l.body.computers ≠ [] then .error .computerInRecovery
      else if l.body.version ≠ 1 then .error .badAuthorisation
      else if r.body.oldKey = cur.accountKey ∧ r.body.newList = l.body ∧
              l.body.accountKey ≠ cur.accountKey ∧
              r.sig.Valid cur.recovery (.recover r.body)
        then .ok { current := l }
      else .error .badAuthorisation

end Tacenta.MultiDevice
