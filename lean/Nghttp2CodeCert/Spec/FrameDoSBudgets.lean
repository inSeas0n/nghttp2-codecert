/-
  Nghttp2CodeCert — Pillar 2 Tier-2 Models: Frame DoS Budgets (H03, H04, H06)
  Targets:
    H03: CVE-2024-28182 (GHSA-x6x3-gv8h-m57q, lib/nghttp2_session.c num_continuations > max_continuations)
    H04: CVE-2023-44487 (GHSA-vx74-f528-fxqg, lib/nghttp2_session.c stream_reset_ratelim + GOAWAY)
    H06: CVE-2020-11080 (GHSA-q5wr-xfw9-q7xr, lib/nghttp2_session.c max_settings 6-byte entry cap)
-/
import Vendor.ConstellationCoreSingle
import Nghttp2CodeCert.Spec.SecuritySpec

namespace Nghttp2CodeCert.Spec

open ConstellationCore.Protocol
open ConstellationCore.MemLayout

/-- Default nghttp2 CONTINUATION limit (`NGHTTP2_DEFAULT_MAX_CONTINUATIONS`). -/
def NGHTTP2_DEFAULT_MAX_CONTINUATIONS : Nat := 8

/-- Default nghttp2 Rapid Reset burst (`NGHTTP2_DEFAULT_STREAM_RESET_BURST`). -/
def NGHTTP2_DEFAULT_STREAM_RESET_BURST : Nat := 1000

/-- Default nghttp2 SETTINGS entry cap (`NGHTTP2_DEFAULT_MAX_SETTINGS`). -/
def NGHTTP2_DEFAULT_MAX_SETTINGS : Nat := 32

/-- RFC 9113 §6.5 SETTINGS entry size in bytes (2-byte ID + 4-byte value). -/
def NGHTTP2_SETTINGS_ENTRY_BYTES : Nat := 6

/-- Result of ingesting one CONTINUATION frame (H03). -/
structure H03ContResult where
  contNext : Nat
  accepted : Bool
  errTooMany : Bool
  deriving Repr, DecidableEq

/-- Clean H03 step (nghttp2 v1.72.0): enforces `++session->num_continuations > session->max_continuations`
    regardless of whether the stream was already reset (`streamReset = true`). -/
def h03StepContClean (contSeen maxCont : Nat) (_streamReset : Bool) : H03ContResult :=
  match decide (contSeen < maxCont) with
  | true => { contNext := contSeen + 1, accepted := true, errTooMany := false }
  | false => { contNext := contSeen, accepted := false, errTooMany := true }

/-- Reverted H03 step (CVE-2024-28182): drops the `max_continuations` guard, accepting unbounded CONTINUATIONs. -/
def h03StepContReverted (contSeen _maxCont : Nat) (_streamReset : Bool) : H03ContResult :=
  { contNext := contSeen + 1, accepted := true, errTooMany := false }

/-- Operational state for H03 CONTINUATION budget tracking across header blocks. -/
structure ContBudgetState where
  contSeen : Nat
  maxCont : Nat
  lastAccepted : Bool
  overflowObserved : Bool
  deriving Repr, DecidableEq

def contBudgetInit (maxCont : Nat) (s : ContBudgetState) : Prop :=
  maxCont ≥ 1 ∧
  s = { contSeen := 0, maxCont := maxCont, lastAccepted := false, overflowObserved := false }

inductive ContStepClean : ContBudgetState → ContBudgetState → Prop where
  | recvCont (s : ContBudgetState) (streamReset : Bool) :
      ContStepClean s {
        s with
        contSeen := (h03StepContClean s.contSeen s.maxCont streamReset).contNext
        lastAccepted := (h03StepContClean s.contSeen s.maxCont streamReset).accepted
        overflowObserved := s.overflowObserved ||
          decide ((h03StepContClean s.contSeen s.maxCont streamReset).contNext > s.maxCont)
      }
  | endHeaders (s : ContBudgetState) :
      ContStepClean s { s with contSeen := 0, lastAccepted := false }

inductive ContStepReverted : ContBudgetState → ContBudgetState → Prop where
  | recvCont (s : ContBudgetState) (streamReset : Bool) :
      ContStepReverted s {
        s with
        contSeen := (h03StepContReverted s.contSeen s.maxCont streamReset).contNext
        lastAccepted := (h03StepContReverted s.contSeen s.maxCont streamReset).accepted
        overflowObserved := s.overflowObserved ||
          decide ((h03StepContReverted s.contSeen s.maxCont streamReset).contNext > s.maxCont)
      }
  | endHeaders (s : ContBudgetState) :
      ContStepReverted s { s with contSeen := 0, lastAccepted := false }

def contSysClean (maxCont : Nat) : TransSys ContBudgetState :=
  { init := contBudgetInit maxCont, step := ContStepClean }

def contSysReverted (maxCont : Nat) : TransSys ContBudgetState :=
  { init := contBudgetInit maxCont, step := ContStepReverted }

/-- Result of ingesting one Rapid Reset RST_STREAM frame (H04). -/
structure H04RstResult where
  rstNext : Nat
  accepted : Bool
  goawaySent : Bool
  deriving Repr, DecidableEq

/-- Clean H04 step (nghttp2 v1.72.0): drains 1 token from `stream_reset_ratelim` burst budget;
    on exhaustion (`rstCnt >= rstBudget`), terminates session with GOAWAY. -/
def h04StepRstClean (rstCnt rstBudget : Nat) : H04RstResult :=
  match decide (rstCnt < rstBudget) with
  | true => { rstNext := rstCnt + 1, accepted := true, goawaySent := false }
  | false => { rstNext := rstCnt, accepted := false, goawaySent := true }

/-- Reverted H04 step (CVE-2023-44487): skips `session_update_stream_reset_ratelim`, accepting unbounded RST_STREAMs. -/
def h04StepRstReverted (rstCnt _rstBudget : Nat) : H04RstResult :=
  { rstNext := rstCnt + 1, accepted := true, goawaySent := false }

/-- Operational state for H04 Rapid Reset burst budget tracking. -/
structure RstBudgetState where
  rstCnt : Nat
  rstBudget : Nat
  goawaySent : Bool
  budgetBreached : Bool
  deriving Repr, DecidableEq

def rstBudgetInit (rstBudget : Nat) (s : RstBudgetState) : Prop :=
  rstBudget ≥ 1 ∧
  s = { rstCnt := 0, rstBudget := rstBudget, goawaySent := false, budgetBreached := false }

inductive RstStepClean : RstBudgetState → RstBudgetState → Prop where
  | recvRst (s : RstBudgetState) :
      RstStepClean s {
        s with
        rstCnt := (h04StepRstClean s.rstCnt s.rstBudget).rstNext
        goawaySent := s.goawaySent || (h04StepRstClean s.rstCnt s.rstBudget).goawaySent
        budgetBreached := s.budgetBreached ||
          decide ((h04StepRstClean s.rstCnt s.rstBudget).rstNext > s.rstBudget)
      }

inductive RstStepReverted : RstBudgetState → RstBudgetState → Prop where
  | recvRst (s : RstBudgetState) :
      RstStepReverted s {
        s with
        rstCnt := (h04StepRstReverted s.rstCnt s.rstBudget).rstNext
        goawaySent := s.goawaySent || (h04StepRstReverted s.rstCnt s.rstBudget).goawaySent
        budgetBreached := s.budgetBreached ||
          decide ((h04StepRstReverted s.rstCnt s.rstBudget).rstNext > s.rstBudget)
      }

def rstSysClean (rstBudget : Nat) : TransSys RstBudgetState :=
  { init := rstBudgetInit rstBudget, step := RstStepClean }

def rstSysReverted (rstBudget : Nat) : TransSys RstBudgetState :=
  { init := rstBudgetInit rstBudget, step := RstStepReverted }

/-- Result of validating an incoming SETTINGS frame payload (H06). -/
structure H06SettingsResult where
  nEntries : Nat
  accepted : Bool
  enhanceYourCalm : Bool
  deriving Repr, DecidableEq

/-- Clean H06 validator (nghttp2 v1.72.0): checks 6-byte alignment (`payloadBytes % 6 == 0`)
    and `nEntries <= maxSettings` (using `ConstellationCore.MemLayout.mulFitsBound` for byte cap). -/
def h06EvalSettingsClean (payloadBytes maxSettings : Nat) : H06SettingsResult :=
  let aligned := decide (payloadBytes % NGHTTP2_SETTINGS_ENTRY_BYTES = 0)
  let nEntries := payloadBytes / NGHTTP2_SETTINGS_ENTRY_BYTES
  let fitsEntries := decide (nEntries ≤ maxSettings)
  let fitsBytes := mulFitsBound nEntries NGHTTP2_SETTINGS_ENTRY_BYTES (NGHTTP2_SETTINGS_ENTRY_BYTES * maxSettings)
  match aligned with
  | false => { nEntries := nEntries, accepted := false, enhanceYourCalm := false }
  | true =>
      match fitsEntries && fitsBytes with
      | true => { nEntries := nEntries, accepted := true, enhanceYourCalm := false }
      | false => { nEntries := nEntries, accepted := false, enhanceYourCalm := true }

/-- Reverted H06 validator (CVE-2020-11080): omits `iframe->max_niv - 1 > session->max_settings`,
    accepting arbitrarily large 6-byte-aligned SETTINGS frames. -/
def h06EvalSettingsReverted (payloadBytes _maxSettings : Nat) : H06SettingsResult :=
  let aligned := decide (payloadBytes % NGHTTP2_SETTINGS_ENTRY_BYTES = 0)
  let nEntries := payloadBytes / NGHTTP2_SETTINGS_ENTRY_BYTES
  { nEntries := nEntries, accepted := aligned, enhanceYourCalm := false }

end Nghttp2CodeCert.Spec
