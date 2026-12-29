import Tacenta.MultiDevice

/-!
# Multi-device: properties of the device-list model

The properties of the device-list model (`Tacenta.MultiDevice`), over
arbitrary events and traces, and concrete traces of the main journeys.

The server is the adversary throughout: it chooses which lists, handovers and
recoveries a contact sees, in what order, how often, and when by the contact's
clock. A person's `check` is the only event it cannot make. Signatures are
abstract (`Tacenta.MultiDevice.Sig.Valid`), so a statement such as "signed by the
held key" is relative to that key's holder; unforgeability is the signature
scheme's assumption, not this module's.

P1 `p1_lineage`, `p1_accepted_signed`, `p1_trace`: keys change only by a check
   or a valid handover (and the recovery key only by a check or a rotation),
   and every accepted list is signed by the resulting held key.
P2 `p2_same_key_version`, `p2_stale_refused`, `p2_replay`: under one key,
   versions strictly increase and a replay changes nothing. A valid handover
   adopts a new key's list at any version (`p2_new_key_any_version`); a
   recovered list is the new key's first (version 1); and a person's check
   adopts any version under any key, the held one included, because the
   person saw it (`p2_check_may_lower`).
P3 `p3_trace`, `p3_clamp`, `p3_lapse_exact`: a computer is signed in only
   within `lapse` of the contact's clock at receipt of the newest list naming
   it.
P4 `p4_release`, `p4_key_change`, `p4_trace`: a hold ends only by a check or
   a valid handover from the held key, and the held key changes only at such
   an event, so an unchecked new key is never adopted. The earlier wording
   ("never leaves held without a check") is false: `p4_earlier_wording_false`.
P5 `p5_handover_needs_both`: a handover without both signatures is refused.
P6 `p6_records_from_phone`, `p6_computer_refused`.
P7 `p7_cannot_check`, `p7_stale_contact_accepts_old_card`: a handover whose
   recovery signature is not by the held recovery key is refused and leaves
   the contact as it was; one made with the keys a contact holds is accepted,
   whatever the server has since published (stated, not forbidden).
P8 `p8_authorised`, `p8_hold_needs_recovery_key`, `p8_key_needs_both`: no
   event the server makes without a valid account-key or recovery-key
   signature changes anything; a hold needs the held recovery key, a key
   change both held keys.
P9 `p9_accepted_shaped`, `p9_trace`, `p9_pending_checked`: every accepted
   list and every pending one has exactly one phone and at most one computer;
   a pending list keeps the recovery key held when it arrived.
P10 `p10_hold`: during a hold, the held key and the status change only by a
   check or a valid handover; otherwise only the held list (higher version
   under the held key) and either the pending list (a valid recovery) or the
   recovery key (a rotation signed by the held keys, which clears the pending
   list) may change.
-/

set_option linter.unusedSimpArgs false

namespace Tacenta.MultiDeviceProperties

open Tacenta.MultiDevice

/-! ## Reverse induction on traces -/

theorem snoc_induction {α : Type} {motive : List α → Prop} (nil : motive [])
    (snoc : ∀ xs x, motive xs → motive (xs ++ [x])) : ∀ l, motive l := by
  intro l
  have : ∀ r : List α, motive r.reverse := by
    intro r
    induction r with
    | nil => simpa using nil
    | cons x r ih => simpa using snoc _ x ih
  simpa using this l.reverse

theorem run_snoc (c : Contact) (evs : List Event) (e : Event) :
    run c (evs ++ [e]) = apply (run c evs) e := by
  simp [run, List.foldl_append]

theorem apply_of_ok {c c' : Contact} {e : Event} (h : step c e = .ok c') : apply c e = c' := by
  simp [apply, h]

theorem apply_of_error {c : Contact} {e : Event} {r : Refusal} (h : step c e = .error r) :
    apply c e = c := by
  simp [apply, h]

/-! ## What each step does when it succeeds -/

set_option hygiene false in
local macro "gsimp " g:ident : tactic =>
  `(tactic| simp only [$g:ident, ne_eq, not_true_eq_false, not_false_eq_true, if_true, if_false,
      ↓reduceIte] at h)

theorem acceptList_ok {c : Contact} {l : SignedList} {rot : Option Sig} {clk : Clock} {c' : Contact}
    (h : acceptList c l rot clk = .ok c') :
    SameAccount c l.body ∧ Shaped l.body ∧ l.body.version ≤ maxVersion ∧
    l.body.accountKey = c.accountKey ∧ c.held.body.version < l.body.version ∧
    l.sig.Valid c.accountKey (.list l.body) ∧
    c' = { install c l clk with pending := if l.body.recovery = c.recovery then c.pending else none } ∧
    (l.body.recovery = c.recovery ∨ ∃ s, rot = some s ∧ s.Valid c.recovery (.rotate l.body)) := by
  unfold acceptList at h
  by_cases g1 : SameAccount c l.body <;> gsimp g1
  case neg => cases h
  by_cases g2 : Shaped l.body <;> gsimp g2
  case neg => cases h
  by_cases g3 : maxVersion < l.body.version <;> gsimp g3
  case pos => cases h
  by_cases g4 : l.body.accountKey = c.accountKey <;> gsimp g4
  case neg => cases h
  by_cases g5 : l.body.version ≤ c.held.body.version <;> gsimp g5
  case pos => cases h
  by_cases g6 : l.sig.Valid c.accountKey (.list l.body) <;> gsimp g6
  case neg => cases h
  refine ⟨g1, g2, by omega, g4, by omega, g6, ?_⟩
  by_cases g7 : l.body.recovery = c.recovery <;> gsimp g7
  case pos => cases h; exact ⟨by simp [g7, install], .inl g7⟩
  cases rot with
  | none => cases h
  | some s =>
    by_cases g8 : s.Valid c.recovery (.rotate l.body) <;> simp only [g8, if_true, if_false] at h
    case pos => cases h; exact ⟨by simp [g7], .inr ⟨s, rfl, g8⟩⟩
    case neg => cases h

theorem acceptHandover_ok {c : Contact} {l : SignedList} {hv : Handover} {clk : Clock}
    {c' : Contact} (h : acceptHandover c l hv clk = .ok c') :
    SameAccount c l.body ∧ Shaped l.body ∧ l.body.version ≤ maxVersion ∧
    HandoverValid c l hv ∧ l.body.accountKey ≠ c.accountKey ∧ l.SelfSigned ∧
    l.body.recovery = c.recovery ∧
    c' = { install c l clk with status := .ok, pending := none } := by
  unfold acceptHandover at h
  by_cases g1 : SameAccount c l.body <;> gsimp g1
  case neg => cases h
  by_cases g2 : Shaped l.body <;> gsimp g2
  case neg => cases h
  by_cases g3 : maxVersion < l.body.version <;> gsimp g3
  case pos => cases h
  by_cases g4 : hv.recSig.Valid c.recovery (.handover hv.body) <;> gsimp g4
  case neg => cases h
  by_cases g5 : HandoverValid c l hv <;> gsimp g5
  case neg => cases h
  by_cases g6 : l.body.accountKey = c.accountKey <;> gsimp g6
  case pos => cases h
  by_cases g7 : l.SelfSigned <;> gsimp g7
  case neg => cases h
  by_cases g8 : l.body.recovery = c.recovery <;> gsimp g8
  case neg => cases h
  cases h
  exact ⟨g1, g2, by omega, g5, g6, g7, g8, rfl⟩

theorem acceptRecover_ok {c : Contact} {l : SignedList} {r : Recover} {clk : Clock}
    {c' : Contact} (h : acceptRecover c l r clk = .ok c') :
    (l.body.accountKey = c.accountKey ∧ acceptList c l none clk = .ok c') ∨
    (l.body.accountKey ≠ c.accountKey ∧ SameAccount c l.body ∧ Shaped l.body ∧
      RecoverValid c l r ∧ l.body.version = 1 ∧ l.body.recovery = c.recovery ∧ l.SelfSigned ∧
      c' = { c with status := .held, pending := some l }) := by
  unfold acceptRecover at h
  by_cases g0 : l.body.accountKey = c.accountKey <;> gsimp g0
  case pos => exact .inl ⟨g0, h⟩
  by_cases g1 : SameAccount c l.body <;> gsimp g1
  case neg => cases h
  by_cases g2 : Shaped l.body <;> gsimp g2
  case neg => cases h
  by_cases g4 : RecoverValid c l r <;> gsimp g4
  case neg => cases h
  by_cases g5 : l.body.version = 1 <;> gsimp g5
  case neg => cases h
  by_cases g6 : l.body.recovery = c.recovery <;> gsimp g6
  case neg => cases h
  by_cases g7 : l.SelfSigned <;> gsimp g7
  case neg => cases h
  cases h
  exact .inr ⟨g0, g1, g2, g4, g5, g6, g7, rfl⟩

theorem check_ok {c : Contact} {l : SignedList} {clk : Clock} {c' : Contact}
    (h : check c l clk = .ok c') :
    SameAccount c l.body ∧ Shaped l.body ∧ l.body.version ≤ maxVersion ∧ l.SelfSigned ∧
      c' = { install c l clk with status := .ok, pending := none } := by
  unfold check at h
  by_cases g1 : SameAccount c l.body <;> gsimp g1
  case neg => cases h
  by_cases g2 : Shaped l.body <;> gsimp g2
  case neg => cases h
  by_cases g3 : maxVersion < l.body.version <;> gsimp g3
  case pos => cases h
  by_cases g4 : l.SelfSigned <;> gsimp g4
  case neg => cases h
  cases h
  exact ⟨g1, g2, by omega, g4, rfl⟩

/-- A recovery under the held key is a list: it holds nothing. -/
theorem acceptList_ok_selfSigned {c : Contact} {l : SignedList} {rot : Option Sig} {clk : Clock}
    {c' : Contact} (h : acceptList c l rot clk = .ok c') : l.SelfSigned := by
  obtain ⟨_, _, _, hk, _, hs, _⟩ := acceptList_ok h
  unfold SignedList.SelfSigned; rw [hk]; exact hs

/-- An accepted list keeps the recovery key and the pending list, or is a
rotation, which drops the pending list. -/
theorem acceptList_pending {c : Contact} {l : SignedList} {rot : Option Sig} {clk : Clock}
    {c' : Contact} (h : acceptList c l rot clk = .ok c') :
    (c'.pending = c.pending ∧ c'.recovery = c.recovery) ∨
    (c'.pending = none ∧ c'.recovery = l.body.recovery ∧ l.body.recovery ≠ c.recovery ∧
      ∃ s, rot = some s ∧ s.Valid c.recovery (.rotate l.body)) := by
  obtain ⟨_, _, _, _, _, _, rfl, hr⟩ := acceptList_ok h
  by_cases g : l.body.recovery = c.recovery
  · exact .inl ⟨by simp [g], g⟩
  · rcases hr with hr | hr
    · exact absurd hr g
    · exact .inr ⟨by simp [g], rfl, g, hr⟩

/-- Every successful step either holds on a valid recovery (keys, list and
clocks unchanged) or installs the event's list under that list's own keys,
clamped, with its shape checked. -/
theorem step_ok_cases {c c' : Contact} {e : Event} (h : step c e = .ok c') :
    (c' = { c with status := .held, pending := some e.list? } ∧
      e.list?.body.accountKey ≠ c.accountKey ∧
      (∃ l r clk, e = .recover l r clk ∧ RecoverValid c l r) ∧
      SameAccount c e.list?.body ∧ Shaped e.list?.body ∧ e.list?.body.version = 1 ∧
      e.list?.body.recovery = c.recovery ∧ e.list?.SelfSigned) ∨
    (c'.held = e.list? ∧ c'.accountKey = e.list?.body.accountKey ∧
      c'.recovery = e.list?.body.recovery ∧ e.list?.SelfSigned ∧ Shaped e.list?.body ∧
      c'.recIssued = min e.list?.body.issued e.clock ∧ c'.receivedAt = e.clock ∧
      (c'.status = c.status ∨ c'.status = .ok ∧
        ((∃ l clk, e = .check l clk) ∨ ∃ l hv clk, e = .handover l hv clk ∧ HandoverValid c l hv)) ∧
      (e.list?.body.accountKey = c.accountKey → e.FromServer →
        c.held.body.version < e.list?.body.version) ∧
      (e.list?.body.accountKey ≠ c.accountKey →
        (∃ l clk, e = .check l clk) ∨ ∃ l hv clk, e = .handover l hv clk ∧ HandoverValid c l hv)) := by
  cases e with
  | list l rot clk =>
    change acceptList c l rot clk = _ at h
    simp only [Event.list?, Event.clock]
    have hs := acceptList_ok_selfSigned h
    obtain ⟨_, hsh, _, hk, hv, _, rfl, _⟩ := acceptList_ok h
    exact .inr ⟨rfl, rfl, rfl, hs, hsh, rfl, rfl, .inl rfl, fun _ _ => hv,
      fun hn => absurd hk hn⟩
  | recover l r clk =>
    change acceptRecover c l r clk = _ at h
    simp only [Event.list?, Event.clock]
    rcases acceptRecover_ok h with ⟨_, h'⟩ | ⟨hk, h1, h2, h4, h3, h5, h6, rfl⟩
    · have hs := acceptList_ok_selfSigned h'
      obtain ⟨_, hsh, _, hk, hv, _, rfl, _⟩ := acceptList_ok h'
      exact .inr ⟨rfl, rfl, rfl, hs, hsh, rfl, rfl, .inl rfl, fun _ _ => hv,
        fun hn => absurd hk hn⟩
    · exact .inl ⟨rfl, hk, ⟨l, r, clk, rfl, h4⟩, h1, h2, h3, h5, h6⟩
  | handover l hv clk =>
    change acceptHandover c l hv clk = _ at h
    simp only [Event.list?, Event.clock]
    obtain ⟨_, hsh, _, hval, hk, hs, _, rfl⟩ := acceptHandover_ok h
    exact .inr ⟨rfl, rfl, rfl, hs, hsh, rfl, rfl, .inr ⟨rfl, .inr ⟨l, hv, clk, rfl, hval⟩⟩,
      fun he => absurd he hk, fun _ => .inr ⟨l, hv, clk, rfl, hval⟩⟩
  | check l clk =>
    change check c l clk = _ at h
    simp only [Event.list?, Event.clock]
    obtain ⟨_, hsh, _, hs, rfl⟩ := check_ok h
    exact .inr ⟨rfl, rfl, rfl, hs, hsh, rfl, rfl, .inr ⟨rfl, .inl ⟨l, clk, rfl⟩⟩,
      fun _ hf => hf.elim, fun _ => .inl ⟨l, clk, rfl⟩⟩

/-! ## P1: lists are accepted only under a checked key or one reached by valid handovers -/

/-- How a contact's account key and recovery key may change in one event. -/
inductive AnchorStep (c : Contact) : Event → Contact → Prop
  /-- Neither key changes. -/
  | keep {e c'} : c'.accountKey = c.accountKey → c'.recovery = c.recovery → AnchorStep c e c'
  /-- A person's check. -/
  | check {l clk c'} : AnchorStep c (.check l clk) c'
  /-- A list under the held account key, with a rotation signature by the
  held recovery key: only the recovery key changes. -/
  | rotate {l s clk c'} : c'.accountKey = c.accountKey →
      l.sig.Valid c.accountKey (.list l.body) → s.Valid c.recovery (.rotate l.body) →
      c'.recovery = l.body.recovery → AnchorStep c (.list l (some s) clk) c'
  /-- A handover valid under both held keys: the account key becomes the one
  it names; the recovery key stays. -/
  | handover {l hv clk c'} : HandoverValid c l hv → c'.accountKey = hv.body.newKey →
      c'.recovery = c.recovery → AnchorStep c (.handover l hv clk) c'

/-- From a contact's checked state, every key it holds after each event of a
trace was reached by one of the `AnchorStep` ways from the one before. -/
inductive Lineage (c0 : Contact) : List Event → Prop
  | nil : Lineage c0 []
  | snoc {evs e} : Lineage c0 evs → AnchorStep (run c0 evs) e (run c0 (evs ++ [e])) →
      Lineage c0 (evs ++ [e])

theorem anchorStep_apply (c : Contact) (e : Event) : AnchorStep c e (apply c e) := by
  cases hs : step c e with
  | error r => rw [apply_of_error hs]; exact .keep rfl rfl
  | ok c' =>
    rw [apply_of_ok hs]
    cases e with
    | list l rot clk =>
      obtain ⟨_, _, _, hk, _, hsig, rfl, hr | ⟨s, rfl, hrot⟩⟩ := acceptList_ok hs
      · exact .keep hk hr
      · exact .rotate hk hsig hrot rfl
    | recover l r clk =>
      rcases acceptRecover_ok hs with ⟨_, h'⟩ | ⟨_, _, _, _, _, _, _, rfl⟩
      · obtain ⟨_, _, _, hk, _, _, rfl, hr | ⟨s, hs', _⟩⟩ := acceptList_ok h'
        · exact .keep hk hr
        · cases hs'
      · exact .keep rfl rfl
    | handover l hv clk =>
      obtain ⟨_, _, _, hval, _, _, hr, rfl⟩ := acceptHandover_ok hs
      exact .handover hval hval.2.2.2.2.1.symm hr
    | check l clk => exact .check

/-- **P1 (lineage).** Along any trace, the held keys change only by a check,
a rotation signed by the held keys, or a handover signed by both held keys. -/
theorem p1_lineage (c0 : Contact) (evs : List Event) : Lineage c0 evs := by
  induction evs using snoc_induction with
  | nil => exact .nil
  | snoc evs e ih => exact .snoc ih (by rw [run_snoc]; exact anchorStep_apply _ _)

/-- The held list is signed by the held account key, which the list names. -/
def Coherent (c : Contact) : Prop :=
  c.accountKey = c.held.body.accountKey ∧ c.recovery = c.held.body.recovery ∧
  c.held.sig.Valid c.accountKey (.list c.held.body)

/-- **P1 (accepted lists).** A step that changes the held list leaves it
signed by the held account key. -/
theorem p1_accepted_signed {c c' : Contact} {e : Event} (h : step c e = .ok c')
    (hn : c'.held ≠ c.held) : Coherent c' := by
  rcases step_ok_cases h with ⟨rfl, _⟩ | ⟨hh, hk, hr, hs, _⟩
  · exact absurd rfl hn
  · refine ⟨by rw [hk, hh], by rw [hr, hh], ?_⟩
    rw [hh, hk]; exact hs

theorem coherent_apply {c : Contact} (hc : Coherent c) (e : Event) : Coherent (apply c e) := by
  cases hs : step c e with
  | error r => rw [apply_of_error hs]; exact hc
  | ok c' =>
    rw [apply_of_ok hs]
    rcases step_ok_cases hs with ⟨rfl, _⟩ | ⟨hh, hk, hr, hsig, _⟩
    · exact hc
    · refine ⟨by rw [hk, hh], by rw [hr, hh], ?_⟩
      rw [hh, hk]; exact hsig

/-- **P1 (traces).** From a checked contact, the held list is always signed by
the held account key. -/
theorem p1_trace (c0 : Contact) (h0 : Coherent c0) (evs : List Event) :
    Coherent (run c0 evs) := by
  induction evs using snoc_induction with
  | nil => exact h0
  | snoc evs e ih => rw [run_snoc]; exact coherent_apply ih e

theorem ofCheck_coherent (l : SignedList) (clk : Clock) (h : l.SelfSigned) :
    Coherent (Contact.ofCheck l clk) := ⟨rfl, rfl, h⟩

/-! ## P2: under one key versions only rise, and a replay changes nothing -/

/-- **P2.** A server event that leaves the account key as it was either raises
the held version or leaves the held list as it was (a hold). Versions count
per account key; only a person's check may adopt a lower or equal version
under any key, the held one included. -/
theorem p2_same_key_version {c c' : Contact} {e : Event} (h : step c e = .ok c')
    (hs : e.FromServer) (hk : c'.accountKey = c.accountKey) :
    c.held.body.version < c'.held.body.version ∨ c'.held = c.held := by
  rcases step_ok_cases h with ⟨rfl, _⟩ | ⟨hh, hk', _, _, _, _, _, _, hv, _⟩
  · exact .inr rfl
  · exact .inl (hh ▸ hv (hk' ▸ hk) hs)

/-- **P2.** A server event carrying a list under the held key at or below the
held version is refused. -/
theorem p2_stale_refused {c : Contact} {e : Event} (hs : e.FromServer)
    (hk : e.list?.body.accountKey = c.accountKey)
    (hv : e.list?.body.version ≤ c.held.body.version) : ∃ r, step c e = .error r := by
  cases h : step c e with
  | error r => exact ⟨r, rfl⟩
  | ok c' =>
    exfalso
    rcases step_ok_cases h with ⟨_, hk', _⟩ | ⟨_, _, _, _, _, _, _, _, hv', _⟩
    · exact hk' hk
    · have := hv' hk hs; omega

theorem acceptRecover_hold_again {c : Contact} {l : SignedList} {r : Recover} {clk : Clock}
    (h0 : l.body.accountKey ≠ c.accountKey) (h1 : SameAccount c l.body) (h2 : Shaped l.body)
    (h3 : l.body.version = 1) (h4 : RecoverValid c l r)
    (h5 : l.body.recovery = c.recovery) (h6 : l.SelfSigned) :
    acceptRecover c l r clk = .ok { c with status := .held, pending := some l } := by
  simp only [acceptRecover, h0, h1, h2, h3, h4, h5, h6, ne_eq, not_true_eq_false, if_false]

/-- **P2 (replay).** Delivering the same server event twice is the same as
delivering it once. -/
theorem p2_replay (c : Contact) (e : Event) (hs : e.FromServer) :
    apply (apply c e) e = apply c e := by
  cases h : step c e with
  | error r => rw [apply_of_error h, apply_of_error h]
  | ok c' =>
    rw [apply_of_ok h]
    rcases step_ok_cases h with
      ⟨rfl, hk, ⟨l, r, clk, rfl, hval⟩, h1, h2, h3, h5, h6⟩ | ⟨hh, hk, _⟩
    · -- a hold: the same recovery holds again, to the same state
      apply apply_of_ok
      exact acceptRecover_hold_again (c := { c with status := .held, pending := some l })
        hk h1 h2 h3 hval h5 h6
    · -- installed: the same list is now held under its own key, so it is stale
      obtain ⟨r, hr⟩ := p2_stale_refused (c := c') hs hk.symm (by rw [hh]; exact Nat.le_refl _)
      exact apply_of_error hr

/-- **P2.** A check or a valid handover adopts the new key's list at whatever
version it carries (versions count per account key). -/
theorem p2_new_key_any_version {c : Contact} {l : SignedList} {hv : Handover} {clk : Clock}
    (hval : HandoverValid c l hv) (h1 : SameAccount c l.body) (h2 : Shaped l.body)
    (h3 : l.body.version ≤ maxVersion) (hk : l.body.accountKey ≠ c.accountKey)
    (h4 : l.SelfSigned) (h5 : l.body.recovery = c.recovery) :
    step c (.handover l hv clk) = .ok { install c l clk with status := .ok, pending := none } := by
  have h3' : ¬ maxVersion < l.body.version := by omega
  have hr : hv.recSig.Valid c.recovery (.handover hv.body) := hval.2.2.2.2.2.2.2
  simp only [step, acceptHandover, h1, h2, h3', hr, hval, hk, h4, h5, ne_eq, not_true_eq_false,
    if_false]

/-! ## P3: a computer is signed in only within the lapse, by the contact's clock -/

/-- The recorded issued time is at most both the list's issued time and the
contact's clock when it accepted the list. -/
def Clamped (c : Contact) : Prop :=
  c.recIssued ≤ c.receivedAt ∧ c.recIssued ≤ c.held.body.issued

theorem clamped_apply {c : Contact} (hc : Clamped c) (e : Event) : Clamped (apply c e) := by
  cases hs : step c e with
  | error r => rw [apply_of_error hs]; exact hc
  | ok c' =>
    rw [apply_of_ok hs]
    rcases step_ok_cases hs with ⟨rfl, _⟩ | ⟨hh, _, _, _, _, hi, hr, _⟩
    · exact hc
    · unfold Clamped; rw [hi, hr, hh]; exact ⟨Nat.min_le_right _ _, Nat.min_le_left _ _⟩

theorem ofCheck_clamped (l : SignedList) (clk : Clock) : Clamped (Contact.ofCheck l clk) :=
  ⟨Nat.min_le_right _ _, Nat.min_le_left _ _⟩

/-- **P3 (clamp).** A step that installs a list records an issued time no
later than the contact's own clock at that step, whatever `issued` says. -/
theorem p3_clamp {c c' : Contact} {e : Event} (h : step c e = .ok c') (hn : c'.held ≠ c.held) :
    c'.recIssued ≤ e.clock ∧ c'.receivedAt = e.clock := by
  rcases step_ok_cases h with ⟨rfl, _⟩ | ⟨_, _, _, _, _, hi, hr, _⟩
  · exact absurd rfl hn
  · rw [hi]; exact ⟨Nat.min_le_right _ _, hr⟩

/-- **P3 (window).** A computer is signed in only if the held list names it,
the contact is not on hold, and the contact's clock is within `lapse` of its
clock when it accepted that list (and of the list's own issued time). -/
theorem p3_window {c : Contact} {clk : Clock} {d : Ident} (hc : Clamped c)
    (hon : computerOn c clk d = true) :
    c.status = .ok ∧ d ∈ c.held.body.computers ∧ clk < c.recIssued + lapse ∧
      clk < c.receivedAt + lapse ∧ clk < c.held.body.issued + lapse := by
  unfold computerOn at hon
  have ⟨h1, h2, h3⟩ := of_decide_eq_true hon
  exact ⟨h1, h2, h3, Nat.lt_of_lt_of_le h3 (Nat.add_le_add_right hc.1 _),
    Nat.lt_of_lt_of_le h3 (Nat.add_le_add_right hc.2 _)⟩

theorem clamped_run (c0 : Contact) (h0 : Clamped c0) (evs : List Event) :
    Clamped (run c0 evs) := by
  induction evs using snoc_induction with
  | nil => exact h0
  | snoc evs e ih => rw [run_snoc]; exact clamped_apply ih e

/-- **P3 (traces).** For any events the server chooses, from a checked contact. -/
theorem p3_trace (c0 : Contact) (h0 : Clamped c0) (evs : List Event) (clk : Clock) (d : Ident)
    (hon : computerOn (run c0 evs) clk d = true) :
    let c := run c0 evs
    c.status = .ok ∧ d ∈ c.held.body.computers ∧ clk < c.receivedAt + lapse ∧
      clk < c.held.body.issued + lapse := by
  have := p3_window (clamped_run c0 h0 evs) hon
  exact ⟨this.1, this.2.1, this.2.2.2.1, this.2.2.2.2⟩

/-- The lapse is exact: listed and not on hold, the computer is signed in
exactly until the recorded issued time plus 14 days. -/
theorem p3_lapse_exact {c : Contact} {clk : Clock} {d : Ident} (hs : c.status = .ok)
    (hd : d ∈ c.held.body.computers) :
    computerOn c clk d = true ↔ clk < c.recIssued + lapse := by
  unfold computerOn; simp [hs, hd]

/-! ## P4: a hold ends only by a check or a valid handover -/

/-- **P4.** A hold ends only by a check or a handover valid under both held
keys. -/
theorem p4_release {c c' : Contact} {e : Event} (hheld : c.status = .held)
    (h : step c e = .ok c') (hok : c'.status = .ok) :
    (∃ l clk, e = .check l clk) ∨ ∃ l hv clk, e = .handover l hv clk ∧ HandoverValid c l hv := by
  rcases step_ok_cases h with ⟨rfl, _⟩ | ⟨_, _, _, _, _, _, _, hst | ⟨_, hw⟩, _⟩
  · simp at hok
  · rw [hst, hheld] at hok; cases hok
  · exact hw

/-- **P4.** The held account key changes only at a check or a valid handover;
so a new key without one, a recovered key included, is never adopted. -/
theorem p4_key_change {c c' : Contact} {e : Event} (h : step c e = .ok c')
    (hk : c'.accountKey ≠ c.accountKey) :
    (∃ l clk, e = .check l clk) ∨ ∃ l hv clk, e = .handover l hv clk ∧ HandoverValid c l hv := by
  rcases step_ok_cases h with ⟨rfl, _⟩ | ⟨_, hk', _, _, _, _, _, _, _, hw⟩
  · exact absurd rfl hk
  · exact hw (hk' ▸ hk)

/-- **P4 (traces).** If the held account key ever differs from the checked
one, some event on the way was a check or a handover valid under the keys held
just before it. -/
theorem p4_trace (c0 : Contact) (evs : List Event)
    (hk : (run c0 evs).accountKey ≠ c0.accountKey) :
    ∃ pre e post, evs = pre ++ e :: post ∧
      ((∃ l clk, e = .check l clk) ∨
        ∃ l hv clk, e = .handover l hv clk ∧ HandoverValid (run c0 pre) l hv) := by
  induction evs using snoc_induction with
  | nil => exact absurd rfl hk
  | snoc evs e ih =>
    by_cases hprev : (run c0 evs).accountKey = c0.accountKey
    · rw [run_snoc] at hk
      refine ⟨evs, e, [], rfl, ?_⟩
      cases anchorStep_apply (run c0 evs) e with
      | keep hk' _ => exact absurd (hk'.trans hprev) hk
      | check => exact .inl ⟨_, _, rfl⟩
      | rotate hk' _ _ _ => exact absurd (hk'.trans hprev) hk
      | handover hval _ _ => exact .inr ⟨_, _, _, rfl, hval⟩
    · obtain ⟨pre, e', post, rfl, hw⟩ := ih hprev
      exact ⟨pre, e', post ++ [e], by simp, hw⟩

/-! ## P5: a handover needs both signatures -/

/-- **P5.** A handover without both a valid account-key signature and a valid
recovery-key signature is refused. -/
theorem p5_handover_needs_both {c : Contact} {l : SignedList} {hv : Handover} {clk : Clock}
    (hsig : ¬ (hv.accSig.Valid c.accountKey (.handover hv.body) ∧
               hv.recSig.Valid c.recovery (.handover hv.body))) :
    ∃ r, step c (.handover l hv clk) = .error r := by
  cases h : step c (.handover l hv clk) with
  | error r => exact ⟨r, rfl⟩
  | ok c' =>
    obtain ⟨_, _, _, hval, _⟩ := acceptHandover_ok h
    exact absurd ⟨hval.2.2.2.2.2.2.1, hval.2.2.2.2.2.2.2⟩ hsig

/-! ## P6: records come only from the phone -/

theorem deviceRun_snoc (s : Devices) (evs : List DeviceEvent) (e : DeviceEvent) :
    deviceRun s (evs ++ [e]) = deviceApply (deviceRun s evs) e := by
  simp [deviceRun, List.foldl_append]

/-- **P6.** From a newly linked computer (no records), every record set the
computer holds is exactly the phone's record set at some earlier point. -/
theorem p6_records_from_phone (s0 : Devices) (h0 : s0.computerRecords = [])
    (evs : List DeviceEvent) :
    (deviceRun s0 evs).computerRecords = [] ∨
      ∃ pre, pre <+: evs ∧ (deviceRun s0 evs).computerRecords = (deviceRun s0 pre).phoneRecords := by
  induction evs using snoc_induction with
  | nil => exact .inl h0
  | snoc evs e ih =>
    have lift : (deviceRun s0 evs).computerRecords = [] ∨
        ∃ pre, pre <+: evs ++ [e] ∧
          (deviceRun s0 evs).computerRecords = (deviceRun s0 pre).phoneRecords := by
      rcases ih with h | ⟨pre, hp, h⟩
      · exact .inl h
      · exact .inr ⟨pre, hp.trans (List.prefix_append _ _), h⟩
    rw [deviceRun_snoc]
    cases e with
    | phoneRecord r => exact lift
    | phoneToComputer =>
      cases hc : (deviceRun s0 evs).computer with
      | none => simp only [deviceApply, deviceStep, hc]; exact lift
      | some d =>
        simp only [deviceApply, deviceStep, hc]
        exact .inr ⟨evs, List.prefix_append _ _, rfl⟩
    | linkComputer d => exact .inl rfl
    | handover p => exact lift
    | computerRecord r => exact lift
    | computerSends => exact lift

/-- **P6.** A computer never makes, changes or sends a record. -/
theorem p6_computer_refused (s : Devices) (r : Record) :
    deviceStep s (.computerRecord r) = .error .fromComputer ∧
      deviceStep s .computerSends = .error .fromComputer := ⟨rfl, rfl⟩

/-! ## P7: after a card change -/

/-- **P7.** A handover whose recovery signature is not by the held recovery
key cannot be checked: it is refused, and the contact stays as it was. This is
both the contact holding the new list shown a handover made with the old card,
and the contact holding the old list shown one made with the new card. -/
theorem p7_cannot_check {c : Contact} {l : SignedList} {hv : Handover} {clk : Clock}
    (hr : hv.recSig.signer ≠ c.recovery) :
    apply c (.handover l hv clk) = c ∧
      (SameAccount c l.body → Shaped l.body → l.body.version ≤ maxVersion →
        step c (.handover l hv clk) = .error .handoverUnchecked) := by
  have hnv : ¬ hv.recSig.Valid c.recovery (.handover hv.body) := fun h => hr h.1
  obtain ⟨r, hr'⟩ := p5_handover_needs_both (l := l) (clk := clk) (fun hb => hnv hb.2)
  refine ⟨apply_of_error hr', fun h1 h2 h3 => ?_⟩
  have h3' : ¬ maxVersion < l.body.version := by omega
  simp only [step, acceptHandover, h1, h2, h3', hnv, not_true_eq_false, not_false_eq_true,
    if_true, if_false]

/-- **P7 (stated, not forbidden).** A contact accepts a handover signed by the
account key and recovery key it holds, whatever the server has since
published. -/
theorem p7_stale_contact_accepts_old_card {c : Contact} {l : SignedList} {hv : Handover}
    {clk : Clock} (hval : HandoverValid c l hv) (h1 : SameAccount c l.body) (h2 : Shaped l.body)
    (h3 : l.body.version ≤ maxVersion) (hk : l.body.accountKey ≠ c.accountKey)
    (h4 : l.SelfSigned) (h5 : l.body.recovery = c.recovery) :
    step c (.handover l hv clk) = .ok { install c l clk with status := .ok, pending := none } :=
  p2_new_key_any_version hval h1 h2 h3 hk h4 h5

/-! ## P8: the server alone changes nothing -/

/-- An event carries a signature that the contact's held keys make
authoritative: a list under the held account key, a handover valid under both
held keys, a recovery valid under the held recovery key, or a person's check. -/
def Authorised (c : Contact) : Event → Prop
  | .list l _ _ => l.sig.Valid c.accountKey (.list l.body)
  | .handover l hv _ => HandoverValid c l hv
  | .recover l r _ => l.sig.Valid c.accountKey (.list l.body) ∨ RecoverValid c l r
  | .check .. => True

/-- **P8.** Every event a contact accepts is authorised by its held keys or a
person; whatever the server sends without such a signature is refused and
changes nothing. -/
theorem p8_authorised {c c' : Contact} {e : Event} (h : step c e = .ok c') : Authorised c e := by
  cases e with
  | list l rot clk => exact (acceptList_ok h).2.2.2.2.2.1
  | handover l hv clk => exact (acceptHandover_ok h).2.2.2.1
  | recover l r clk =>
    rcases acceptRecover_ok h with ⟨_, h'⟩ | ⟨_, _, _, hval, _⟩
    · exact .inl (acceptList_ok h').2.2.2.2.2.1
    · exact .inr hval
  | check l clk => trivial

theorem p8_unauthorised_refused {c : Contact} {e : Event} (hn : ¬ Authorised c e) :
    apply c e = c := by
  cases h : step c e with
  | error r => exact apply_of_error h
  | ok c' => exact absurd (p8_authorised h) hn

/-- **P8.** A contact goes on hold only on a recovery signed by the held
recovery key. -/
theorem p8_hold_needs_recovery_key {c c' : Contact} {e : Event} (h : step c e = .ok c')
    (hok : c.status = .ok) (hheld : c'.status = .held) :
    ∃ l r clk, e = .recover l r clk ∧ RecoverValid c l r ∧
      r.sig.Valid c.recovery (.recover r.body) ∧ r.body.oldKey = c.accountKey := by
  rcases step_ok_cases h with ⟨_, _, ⟨l, r, clk, rfl, hval⟩, _⟩ | ⟨_, _, _, _, _, _, _, hst | ⟨hst, _⟩, _⟩
  · exact ⟨l, r, clk, rfl, hval, hval.2.2.2.2.2, hval.2.2.2.1⟩
  · rw [hst, hok] at hheld; cases hheld
  · rw [hst] at hheld; cases hheld

/-- **P8.** The server alone never changes the held account key: a server
event that does is a handover signed by both held keys. -/
theorem p8_key_needs_both {c c' : Contact} {e : Event} (h : step c e = .ok c')
    (hs : e.FromServer) (hk : c'.accountKey ≠ c.accountKey) :
    ∃ l hv clk, e = .handover l hv clk ∧ HandoverValid c l hv := by
  rcases p4_key_change h hk with ⟨l, clk, rfl⟩ | hw
  · exact hs.elim
  · exact hw

/-! ## P9: every accepted list has the right shape -/

/-- The held list, and any pending one, have exactly one phone and at most one
computer. -/
def ShapedState (c : Contact) : Prop :=
  Shaped c.held.body ∧ ∀ p, c.pending = some p → Shaped p.body

/-- **P9.** A step that changes the held list leaves it with the right shape. -/
theorem p9_accepted_shaped {c c' : Contact} {e : Event} (h : step c e = .ok c')
    (hn : c'.held ≠ c.held) : Shaped c'.held.body := by
  rcases step_ok_cases h with ⟨rfl, _⟩ | ⟨hh, _, _, _, hsh, _⟩
  · exact absurd rfl hn
  · rw [hh]; exact hsh

theorem shaped_apply {c : Contact} (hc : ShapedState c) (e : Event) :
    ShapedState (apply c e) := by
  cases hs : step c e with
  | error r => rw [apply_of_error hs]; exact hc
  | ok c' =>
    rw [apply_of_ok hs]
    rcases step_ok_cases hs with ⟨rfl, _, _, _, hsh, _⟩ | ⟨hh, _, _, _, hsh, _⟩
    · exact ⟨hc.1, fun p hp => by cases hp; exact hsh⟩
    · refine ⟨hh ▸ hsh, fun p hp => ?_⟩
      -- pending is kept or cleared by an install
      cases e with
      | list l rot clk =>
        rcases acceptList_pending hs with ⟨hpe, _⟩ | ⟨hpe, _⟩
        · exact hc.2 p (hpe ▸ hp)
        · rw [hpe] at hp; cases hp
      | recover l r clk =>
        rcases acceptRecover_ok hs with ⟨_, h'⟩ | ⟨_, _, _, _, _, _, _, rfl⟩
        · rcases acceptList_pending h' with ⟨hpe, _⟩ | ⟨hpe, _⟩
          · exact hc.2 p (hpe ▸ hp)
          · rw [hpe] at hp; cases hp
        · cases hp; exact hsh
      | handover l hv clk =>
        obtain ⟨_, _, _, _, _, _, _, rfl⟩ := acceptHandover_ok hs
        cases hp
      | check l clk =>
        obtain ⟨_, _, _, _, rfl⟩ := check_ok hs
        cases hp

/-- **P9 (traces).** From a checked contact, for any events. -/
theorem p9_trace (c0 : Contact) (h0 : ShapedState c0) (evs : List Event) :
    ShapedState (run c0 evs) := by
  induction evs using snoc_induction with
  | nil => exact h0
  | snoc evs e ih => rw [run_snoc]; exact shaped_apply ih e

/-- **P9 (pending lists).** A step that sets a new pending list sets one with
the right shape, under a new key, that keeps the recovery key held at that
step. -/
theorem p9_pending_checked {c c' : Contact} {e : Event} {p : SignedList}
    (h : step c e = .ok c') (hp : c'.pending = some p) (hn : c'.pending ≠ c.pending) :
    Shaped p.body ∧ p.body.recovery = c.recovery ∧ p.body.accountKey ≠ c.accountKey := by
  cases e with
  | list l rot clk =>
    rcases acceptList_pending h with ⟨hpe, _⟩ | ⟨hpe, _⟩
    · exact absurd hpe hn
    · rw [hpe] at hp; cases hp
  | recover l r clk =>
    rcases acceptRecover_ok h with ⟨_, h'⟩ | ⟨hk, _, hsh, _, _, hr, _, rfl⟩
    · rcases acceptList_pending h' with ⟨hpe, _⟩ | ⟨hpe, _⟩
      · exact absurd hpe hn
      · rw [hpe] at hp; cases hp
    · cases hp; exact ⟨hsh, hr, hk⟩
  | handover l hv clk =>
    obtain ⟨_, _, _, _, _, _, _, rfl⟩ := acceptHandover_ok h
    cases hp
  | check l clk =>
    obtain ⟨_, _, _, _, rfl⟩ := check_ok h
    cases hp

/-! ## P10: during a hold -/

/-- **P10.** During a hold, an accepted event that is not a check or a valid
handover keeps the held account key and the hold, and may change only:
the held list, to a higher version under the held key; and either the pending
list, replaced only by a recovery valid under the held recovery key (the
recovery key kept), or the recovery key, only by a rotation signed by both
held keys, which clears the pending list. -/
theorem p10_hold {c c' : Contact} {e : Event} (hheld : c.status = .held)
    (h : step c e = .ok c') :
    (c'.accountKey = c.accountKey ∧ c'.status = .held ∧
      (c'.held = c.held ∨
        (c'.held.body.accountKey = c.accountKey ∧ c.held.body.version < c'.held.body.version)) ∧
      ((c'.recovery = c.recovery ∧
          (c'.pending = c.pending ∨
            ∃ l r clk, e = .recover l r clk ∧ RecoverValid c l r ∧ c'.pending = some l)) ∨
        ∃ l s clk, e = .list l (some s) clk ∧ l.sig.Valid c.accountKey (.list l.body) ∧
          s.Valid c.recovery (.rotate l.body) ∧ c'.recovery = l.body.recovery ∧
          c'.pending = none)) ∨
    (∃ l clk, e = .check l clk) ∨ ∃ l hv clk, e = .handover l hv clk ∧ HandoverValid c l hv := by
  cases e with
  | check l clk => exact .inr (.inl ⟨l, clk, rfl⟩)
  | handover l hv clk => exact .inr (.inr ⟨l, hv, clk, rfl, (acceptHandover_ok h).2.2.2.1⟩)
  | list l rot clk =>
    left
    have hpen := acceptList_pending h
    obtain ⟨_, _, _, hk, hv, hsig, rfl, _⟩ := acceptList_ok h
    refine ⟨hk, hheld, .inr ⟨hk, hv⟩, ?_⟩
    rcases hpen with ⟨hpe, hr⟩ | ⟨hpe, hr, _, s, rfl, hrot⟩
    · exact .inl ⟨hr, .inl hpe⟩
    · exact .inr ⟨l, s, clk, rfl, hsig, hrot, hr, hpe⟩
  | recover l r clk =>
    left
    rcases acceptRecover_ok h with ⟨_, h'⟩ | ⟨_, _, _, hval, _, _, _, rfl⟩
    · have hpen := acceptList_pending h'
      obtain ⟨_, _, _, hk, hv, _, rfl, _⟩ := acceptList_ok h'
      refine ⟨hk, hheld, .inr ⟨hk, hv⟩, ?_⟩
      rcases hpen with ⟨hpe, hr⟩ | ⟨_, _, _, s, hs, _⟩
      · exact .inl ⟨hr, .inl hpe⟩
      · cases hs
    · exact ⟨rfl, rfl, .inl rfl, .inl ⟨rfl, .inr ⟨l, r, clk, rfl, hval, rfl⟩⟩⟩

/-! ## Concrete traces

Deployment 7, account 42, user 5. Account keys 1 and 2, recovery keys 11 and
12, phones 101 and 102, computer 201. Clocks in minutes; `day` = 1440. -/

private def day : Clock := 24 * 60

/-- The refusal of a result, if any (results carry no decidable equality). -/
private def refusalOf {α : Type} : Except Refusal α → Option Refusal
  | .error r => some r
  | .ok _ => none

private def devs (p : Ident) (comp : Option Ident) : List Device :=
  ⟨p, .phone⟩ :: (match comp with | some d => [⟨d, .computer⟩] | none => [])

private def bodyD (v : Nat) (issued : Clock) (k r : KeyId) (ds : List Device) : ListBody :=
  { deployment := 7, account := 42, user := 5, version := v, issued := issued,
    accountKey := k, recovery := r, devices := ds }

private def body (v : Nat) (issued : Clock) (k r : KeyId) (p : Ident) (comp : Option Ident) :
    ListBody :=
  bodyD v issued k r (devs p comp)

/-- A list signed by the account key it names. -/
private def signed (b : ListBody) : SignedList := { body := b, sig := ⟨b.accountKey, .list b⟩ }

private def handoverBy (accKey recKey : KeyId) (old : KeyId) (b : ListBody) : Handover :=
  let hb : HandoverBody :=
    { deployment := 7, account := 42, user := 5, oldKey := old, newKey := b.accountKey, newList := b }
  { body := hb, accSig := ⟨accKey, .handover hb⟩, recSig := ⟨recKey, .handover hb⟩ }

private def recoverBy (recKey : KeyId) (old : KeyId) (b : ListBody) : Recover :=
  let rb : RecoverBody := { deployment := 7, account := 42, user := 5, oldKey := old, newList := b }
  { body := rb, sig := ⟨recKey, .recover rb⟩ }

/-- Checked at day 0: version 3, phone 101 and computer 201, account key 1,
card 11. -/
private def l1 : SignedList := signed (body 3 0 1 11 101 (some 201))
private def c0 : Contact := Contact.ofCheck l1 0

/-- **P4, earlier wording.** "Never leaves `held` without a check" is false:
a contact held by a valid recovery returns to `ok` through a later valid
handover, with no check. The recovered key (9) is never adopted. -/
theorem p4_earlier_wording_false :
    ¬ ∀ (c : Contact) (e : Event) (c' : Contact), c.status = .held → step c e = .ok c' →
      c'.status = .ok → ∃ l clk, e = .check l clk := by
  intro hall
  let lx := signed (body 1 10 9 11 109 none)
  let held := apply c0 (.recover lx (recoverBy 11 1 lx.body) 10)
  let l2 := signed (body 1 20 2 11 102 none)
  have hheld : held.status = .held := by decide
  have hstep : step held (.handover l2 (handoverBy 1 11 1 l2.body) 20) =
      .ok (apply held (.handover l2 (handoverBy 1 11 1 l2.body) 20)) := rfl
  have hok : (apply held (.handover l2 (handoverBy 1 11 1 l2.body) 20)).status = .ok := by decide
  obtain ⟨_, _, he⟩ := hall _ _ _ hheld hstep hok
  cases he

/-- Handover accepted: old phone (key 1) and card (11) move the account to
phone 102 (key 2), computer kept; status `ok`, no check; the new key's list is
adopted at its own version (1, below the held 3). -/
example :
    let l2 := signed (body 1 (1 * day) 2 11 102 (some 201))
    let c := run c0 [.handover l2 (handoverBy 1 11 1 l2.body) (1 * day)]
    c.accountKey = 2 ∧ c.status = .ok ∧ c.held = l2 ∧ c.held.body.version = 1 ∧
      talksWith c (1 * day) 102 = true := by
  decide

/-- A handover with only the old phone's signature (the card's slot signed by
the account key again) cannot be checked: refused, nothing changes. -/
example :
    let l2 := signed (body 1 (1 * day) 2 11 102 (some 201))
    refusalOf (step c0 (.handover l2 (handoverBy 1 1 1 l2.body) (1 * day))) =
      some .handoverUnchecked ∧
    run c0 [.handover l2 (handoverBy 1 1 1 l2.body) (1 * day)] = c0 := by
  decide

/-- A handover whose list changes the card is refused, and nothing changes. -/
example :
    let l2 := signed (body 1 (1 * day) 2 12 102 none)
    refusalOf (step c0 (.handover l2 (handoverBy 1 11 1 l2.body) (1 * day))) =
      some .recoveryChanged ∧
    run c0 [.handover l2 (handoverBy 1 11 1 l2.body) (1 * day)] = c0 ∧
    refusalOf (serverStep { current := l1 } (.handover l2 (handoverBy 1 11 1 l2.body))) =
      some .recoveryChanged := by
  decide

/-- Card change (11 to 12), then a handover with the old card. An honest
server refuses it; a contact holding the new list cannot check it and stays
as it was; a contact that never received the new list accepts one made with
the keys it holds (stated, not forbidden); and that contact, shown a handover
made with the new card, cannot check it and stays as it was. -/
example :
    let lr := signed (body 4 (1 * day) 1 12 101 (some 201))
    let rot : Sig := ⟨11, .rotate lr.body⟩
    let lOld := signed (body 1 (2 * day) 2 12 102 none)
    let lOldStale := signed (body 1 (2 * day) 2 11 102 none)
    let s0 : Server := { current := l1 }
    let afterRotate := serverStep s0 (.publish lr (some rot))
    let cNew := run c0 [.list lr (some rot) (1 * day)]
    (afterRotate.toOption.map Server.current = some lr) ∧
    refusalOf (afterRotate.bind fun s1 =>
      serverStep s1 (.handover lOld (handoverBy 1 11 1 lOld.body))) = some .badAuthorisation ∧
    cNew.recovery = 12 ∧
    refusalOf (step cNew (.handover lOld (handoverBy 1 11 1 lOld.body) (2 * day))) =
      some .handoverUnchecked ∧
    run cNew [.handover lOld (handoverBy 1 11 1 lOld.body) (2 * day)] = cNew ∧
    (run c0 [.handover lOldStale (handoverBy 1 11 1 lOldStale.body) (2 * day)]).accountKey = 2 ∧
    run c0 [.handover lOld (handoverBy 1 12 1 lOld.body) (2 * day)] = c0 := by
  decide

/-- Rotation needs the old card: a new recovery key without a rotation
signature by 11 is refused at the contact and at the server. -/
example :
    let lr := signed (body 4 (1 * day) 1 12 101 (some 201))
    refusalOf (acceptList c0 lr none (1 * day)) = some .badRotate ∧
    refusalOf (acceptList c0 lr (some ⟨12, .rotate lr.body⟩) (1 * day)) = some .badRotate ∧
    refusalOf (serverStep { current := l1 } (.publish lr none)) = some .badRotate := by
  decide

/-- Recovery forces a check: a recovered list (key 2, phone 102, no computer)
with a recovery signed by the held card puts the contact on hold, where it
talks with no device of the account; a list under the held key is still
accepted during the hold, which stays; a person's check ends the hold. -/
example :
    let lrec := signed (body 1 (1 * day) 2 11 102 none)
    let recv := recoverBy 11 1 lrec.body
    let held := run c0 [.recover lrec recv (1 * day)]
    let renew := signed (body 4 (2 * day) 1 11 101 (some 201))
    let held2 := run held [.list renew none (2 * day)]
    let checked := run held2 [.check lrec (3 * day)]
    (serverStep { current := l1 } (.recover lrec recv)).toOption.map Server.current = some lrec ∧
    held.status = .held ∧ held.accountKey = 1 ∧
    talksWith held (1 * day) 101 = false ∧ talksWith held (1 * day) 102 = false ∧
    computerOn held (1 * day) 201 = false ∧
    held2.status = .held ∧ held2.held = renew ∧
    checked.status = .ok ∧ checked.accountKey = 2 ∧ talksWith checked (3 * day) 102 = true := by
  decide

/-- A forged recovery is ignored: one signed by any key but the held card
(here 99), or a list under a new key with no recovery at all, changes
nothing and puts the contact on no hold. -/
example :
    let lx := signed (body 1 (1 * day) 9 99 109 none)
    let forged := recoverBy 99 1 lx.body
    refusalOf (step c0 (.recover lx forged (1 * day))) = some .badRecover ∧
    run c0 [.recover lx forged (1 * day)] = c0 ∧
    refusalOf (step c0 (.list lx none (1 * day))) = some .unknownKey ∧
    run c0 [.list lx none (1 * day), .recover lx forged (1 * day)] = c0 := by
  decide

/-- A list at the maximum version freezes its key: nothing higher is in range
and nothing lower or equal is new. A recovery (checked by signature, the new
key counting from 1) still puts the contact on hold, and a person's check of
the recovered list clears the freeze; versions then rise under the new key. -/
example :
    let lMax := signed (body maxVersion 0 1 11 101 none)
    let cMax := run c0 [.list lMax none 10]
    let over := signed (body (maxVersion + 1) 20 1 11 101 none)
    let again := signed (body maxVersion 20 1 11 101 (some 201))
    let lNew := signed (body 1 (1 * day) 2 11 102 none)
    let lNew2 := signed (body 2 (2 * day) 2 11 102 (some 201))
    let held := run cMax [.recover lNew (recoverBy 11 1 lNew.body) 20]
    let after := run held [.check lNew (1 * day), .list lNew2 none (2 * day)]
    cMax.held = lMax ∧
    refusalOf (step cMax (.list over none 20)) = some .versionOutOfRange ∧
    refusalOf (step cMax (.list again none 20)) = some .staleVersion ∧
    held.status = .held ∧ held.pending = some lNew ∧ held.accountKey = 1 ∧
    after.accountKey = 2 ∧ after.held = lNew2 ∧ after.status = .ok := by
  decide

/-- An old recovery names a key no longer held and is ignored. After a
handover to key 3, a recovery from key 1 (to key 2) is refused; after a
recovery to key 2 is checked, replaying it is only a stale list under the
held key. -/
example :
    let lRec := signed (body 1 (1 * day) 2 11 102 none)
    let oldRec := recoverBy 11 1 lRec.body
    let l3 := signed (body 1 (2 * day) 3 11 103 none)
    let c3 := run c0 [.handover l3 (handoverBy 1 11 1 l3.body) (2 * day)]
    let c2 := run c0 [.recover lRec oldRec (1 * day), .check lRec (2 * day)]
    c3.accountKey = 3 ∧
    refusalOf (step c3 (.recover lRec oldRec (3 * day))) = some .badRecover ∧
    run c3 [.recover lRec oldRec (3 * day)] = c3 ∧
    c2.accountKey = 2 ∧
    refusalOf (step c2 (.recover lRec oldRec (3 * day))) = some .staleVersion ∧
    run c2 [.recover lRec oldRec (3 * day)] = c2 := by
  decide

/-- A recovered list is checked like a held one: one that changes the card,
names two computers, or is not the new key's first list is refused, and
nothing changes. -/
example :
    let lCard := signed (body 1 (1 * day) 2 12 102 none)
    let lTwo := signed (bodyD 1 (1 * day) 2 11 [⟨102, .phone⟩, ⟨201, .computer⟩, ⟨202, .computer⟩])
    let lFive := signed (body 5 (1 * day) 2 11 102 none)
    refusalOf (step c0 (.recover lCard (recoverBy 11 1 lCard.body) (1 * day))) =
      some .recoveryChanged ∧
    refusalOf (step c0 (.recover lTwo (recoverBy 11 1 lTwo.body) (1 * day))) = some .badShape ∧
    refusalOf (step c0 (.recover lFive (recoverBy 11 1 lFive.body) (1 * day))) =
      some .badRecover := by
  decide

/-- During a hold: a rotation signed by the held keys is accepted, the hold
stays and the pending recovered list (on the replaced card) is dropped; a new
valid recovery, under the new card, is then pending. -/
example :
    let lA := signed (body 1 (1 * day) 2 11 102 none)
    let held := run c0 [.recover lA (recoverBy 11 1 lA.body) (1 * day)]
    let lr := signed (body 4 (2 * day) 1 12 101 (some 201))
    let rotated := run held [.list lr (some ⟨11, .rotate lr.body⟩) (2 * day)]
    let lB := signed (body 1 (3 * day) 4 12 104 none)
    let replaced := run rotated [.recover lB (recoverBy 12 1 lB.body) (3 * day)]
    rotated.status = .held ∧ rotated.recovery = 12 ∧ rotated.pending = none ∧
    replaced.status = .held ∧ replaced.pending = some lB ∧ replaced.accountKey = 1 := by
  decide

/-- A rotation during a hold, then a check, cannot bring back the replaced
card through the hold: the recovered list on card 11 is no longer pending,
and the server re-delivering its recovery (signed by 11, no longer held) is
ignored. A check of the new phone's list on the current card ends the hold
with card 12. (A person who checks a list on card 11 adopts it: a check
adopts whatever the person sees.) -/
example :
    let lA := signed (body 1 (1 * day) 2 11 102 none)
    let recA := recoverBy 11 1 lA.body
    let held := run c0 [.recover lA recA (1 * day)]
    let lr := signed (body 4 (2 * day) 1 12 101 (some 201))
    let rotated := run held [.list lr (some ⟨11, .rotate lr.body⟩) (2 * day)]
    let lC := signed (body 1 (3 * day) 2 12 102 none)
    let checked := run rotated [.recover lA recA (3 * day), .check lC (4 * day)]
    held.pending = some lA ∧ rotated.pending = none ∧ rotated.status = .held ∧
    refusalOf (step rotated (.recover lA recA (3 * day))) = some .badRecover ∧
    run rotated [.recover lA recA (3 * day)] = rotated ∧
    checked.status = .ok ∧ checked.accountKey = 2 ∧ checked.recovery = 12 ∧
    (run rotated [.check lA (4 * day)]).recovery = 11 := by
  decide

/-- Shape: a list with two phones, or with two computers, is refused, and so
is a person's check of one. -/
example :
    let twoPhones := signed (bodyD 4 0 1 11 [⟨101, .phone⟩, ⟨102, .phone⟩])
    let twoComputers := signed (bodyD 4 0 1 11 [⟨101, .phone⟩, ⟨201, .computer⟩, ⟨202, .computer⟩])
    let noPhone := signed (bodyD 4 0 1 11 [⟨201, .computer⟩])
    refusalOf (step c0 (.list twoPhones none 10)) = some .badShape ∧
    refusalOf (step c0 (.list twoComputers none 10)) = some .badShape ∧
    refusalOf (step c0 (.check noPhone 10)) = some .badShape := by
  decide

/-- The computer lapses at day 14 by the contact's clock, and a renewal at
day 10 (received at day 10) carries it to day 24. -/
example :
    let renew := signed (body 4 (10 * day) 1 11 101 (some 201))
    let c := run c0 [.list renew none (10 * day)]
    computerOn c0 (14 * day - 1) 201 = true ∧ computerOn c0 (14 * day) 201 = false ∧
    talksWith c0 (14 * day) 101 = true ∧
    computerOn c (24 * day - 1) 201 = true ∧ computerOn c (24 * day) 201 = false := by
  decide

/-- A list dated 100 days ahead gains nothing: received at day 1, it is
recorded at day 1, and the computer lapses at day 15. -/
example :
    let ahead := signed (body 4 (100 * day) 1 11 101 (some 201))
    let c := run c0 [.list ahead none (1 * day)]
    c.recIssued = 1 * day ∧ computerOn c (15 * day - 1) 201 = true ∧
    computerOn c (15 * day) 201 = false := by
  decide

/-- A replayed list changes nothing; an older one is refused. -/
example :
    let l2 := signed (body 4 (1 * day) 1 11 101 none)
    let c := run c0 [.list l2 none (1 * day)]
    run c [.list l2 none (2 * day), .list l1 none (2 * day)] = c ∧
    refusalOf (acceptList c l1 none (2 * day)) = some .staleVersion := by
  decide

/-- A check may lower the held version: here from 3 to 2, under a new key. -/
theorem p2_check_may_lower :
    let c := run c0 [.check (signed (body 2 (1 * day) 2 11 102 none)) (1 * day)]
    c.held.body.version = 2 ∧ c.accountKey = 2 := by
  decide

/-- Records: the phone's records reach a newly linked computer only by the
phone's copy; the computer's own attempts are refused. -/
example :
    let r := c0
    let s0 : Devices := { phone := 101, computer := none, phoneRecords := [], computerRecords := [] }
    let s := deviceRun s0 [.phoneRecord r, .linkComputer 201, .computerRecord r, .phoneToComputer]
    s.computerRecords.length = 1 ∧
      (deviceRun s0 [.phoneRecord r, .linkComputer 201, .computerRecord r]).computerRecords = [] := by
  decide

end Tacenta.MultiDeviceProperties
