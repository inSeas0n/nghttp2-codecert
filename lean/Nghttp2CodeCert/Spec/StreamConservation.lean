/-
  Nghttp2CodeCert — Pillar 3 Tier-2 Models: Stream & Outbound Header-Item Conservation (H05)
  Target:
    H05: CVE-2023-35945 (GHSA-6pcr-v3hg-752p, lib/nghttp2_session.c nghttp2_session_mem_send_internal)
    Frees outbound HEADERS/PUSH_PROMISE item even when on_stream_close_callback returns a fatal error.
-/
import Vendor.ConstellationCoreSingle
import Nghttp2CodeCert.Spec.SecuritySpec

namespace Nghttp2CodeCert.Spec

open ConstellationCore.Protocol

/-- Accounting state of stream and pending outbound header-item allocations. -/
structure StreamMemState where
  created : Nat
  live : Nat
  freed : Nat
  pend : Nat
  leaked : Bool
  deriving Repr, DecidableEq

/-- Result of one teardown transition on failed HEADERS/PUSH_PROMISE send after GOAWAY/RST_STREAM. -/
structure H05TeardownResult where
  liveNext : Nat
  freedNext : Nat
  pendNext : Nat
  itemFreed : Bool
  deriving Repr, DecidableEq

/-- Clean H05 teardown (nghttp2 v1.72.0 / 8720afa30428):
    closes stream AND always calls `nghttp2_outbound_item_free` + `nghttp2_mem_free` BEFORE
    returning fatal `rv2` from `on_stream_close_callback`. -/
def h05TeardownClean (live freed pend : Nat) (_closeCbFatal : Bool) : H05TeardownResult :=
  match live with
  | 0 => { liveNext := 0, freedNext := freed, pendNext := pend, itemFreed := false }
  | k + 1 =>
      let pendNext :=
        match decide (pend = k + 1) with
        | true => pend - 1
        | false => pend
      { liveNext := k, freedNext := freed + 1, pendNext := pendNext, itemFreed := true }

/-- Reverted H05 teardown (CVE-2023-35945):
    when `closeCbFatal = true` (`on_stream_close_callback` returns `NGHTTP2_ERR_CALLBACK_FAILURE`),
    returns `rv2` early BEFORE freeing the pending outbound `item`, leaking `pend`. -/
def h05TeardownReverted (live freed pend : Nat) (closeCbFatal : Bool) : H05TeardownResult :=
  match live with
  | 0 => { liveNext := 0, freedNext := freed, pendNext := pend, itemFreed := false }
  | k + 1 =>
      match closeCbFatal with
      | true =>
          -- Stream closed (live decrements, freed increments), but outbound item is NOT freed -> pend stays high!
          { liveNext := k, freedNext := freed + 1, pendNext := pend, itemFreed := false }
      | false =>
          let pendNext :=
            match decide (pend = k + 1) with
            | true => pend - 1
            | false => pend
          { liveNext := k, freedNext := freed + 1, pendNext := pendNext, itemFreed := true }

/-- Initial state with `created` streams, all live, and `initPend <= created` pending outbound items. -/
def streamMemInit (created initPend : Nat) (s : StreamMemState) : Prop :=
  created ≥ 1 ∧ initPend ≤ created ∧
  s = { created := created, live := created, freed := 0, pend := initPend, leaked := false }

/-- Clean operational transition relation: symmetric leak observer `s.leaked || decide (r.pendNext > r.liveNext)`. -/
inductive StreamMemStepClean : StreamMemState → StreamMemState → Prop where
  | teardown (s : StreamMemState) (closeCbFatal : Bool) (hLive : s.live ≥ 1) :
      StreamMemStepClean s {
        s with
        live := (h05TeardownClean s.live s.freed s.pend closeCbFatal).liveNext
        freed := (h05TeardownClean s.live s.freed s.pend closeCbFatal).freedNext
        pend := (h05TeardownClean s.live s.freed s.pend closeCbFatal).pendNext
        leaked := s.leaked ||
          decide ((h05TeardownClean s.live s.freed s.pend closeCbFatal).pendNext >
                  (h05TeardownClean s.live s.freed s.pend closeCbFatal).liveNext)
      }

/-- Reverted operational transition relation (CVE-2023-35945): identical observer expression, reverted teardown. -/
inductive StreamMemStepReverted : StreamMemState → StreamMemState → Prop where
  | teardown (s : StreamMemState) (closeCbFatal : Bool) (hLive : s.live ≥ 1) :
      StreamMemStepReverted s {
        s with
        live := (h05TeardownReverted s.live s.freed s.pend closeCbFatal).liveNext
        freed := (h05TeardownReverted s.live s.freed s.pend closeCbFatal).freedNext
        pend := (h05TeardownReverted s.live s.freed s.pend closeCbFatal).pendNext
        leaked := s.leaked ||
          decide ((h05TeardownReverted s.live s.freed s.pend closeCbFatal).pendNext >
                  (h05TeardownReverted s.live s.freed s.pend closeCbFatal).liveNext)
      }

def streamMemSysClean (created initPend : Nat) : TransSys StreamMemState :=
  { init := streamMemInit created initPend, step := StreamMemStepClean }

def streamMemSysReverted (created initPend : Nat) : TransSys StreamMemState :=
  { init := streamMemInit created initPend, step := StreamMemStepReverted }

/-- Combined session-send + teardown decision model for H05 golden vectors:
    when peer GOAWAY has not been received, HEADERS send succeeds with 0 leaks;
    when peer GOAWAY was received, HEADERS send is blocked and teardown conserves all allocations. -/
structure H05SessionSendResult where
  sendOk : Bool
  zeroLeak : Bool
  liveAfterOne : Nat
  deriving Repr, DecidableEq

def h05SessionSendClean (goawayRecv : Bool) (nStreams : Nat) (closeCbFatal : Bool) : H05SessionSendResult :=
  let td := h05TeardownClean nStreams 0 nStreams closeCbFatal
  match goawayRecv with
  | false => { sendOk := true, zeroLeak := true, liveAfterOne := nStreams }
  | true => { sendOk := false, zeroLeak := decide (td.pendNext ≤ td.liveNext), liveAfterOne := td.liveNext }

end Nghttp2CodeCert.Spec
