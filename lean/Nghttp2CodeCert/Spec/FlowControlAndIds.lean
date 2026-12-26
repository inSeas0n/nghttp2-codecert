/-
  Nghttp2CodeCert — Pillar 4 Tier-2 Models: RFC 9113 Flow Control (M01) & Odd Client Stream IDs (M02)
  Targets:
    M01: RFC 9113 s6.9.1 WINDOW_UPDATE overflow guard in lib/nghttp2_session.c (`NGHTTP2_MAX_WINDOW_SIZE`)
    M02: RFC 9113 s5.1.1 odd client stream-ID strict monotonicity in lib/nghttp2_session.c (`session_is_new_peer_stream_id`)
-/
import Vendor.ConstellationCoreSingle
import Nghttp2CodeCert.Spec.SecuritySpec

namespace Nghttp2CodeCert.Spec

open ConstellationCore.Protocol
open ConstellationCore.ByteSec

/-- RFC 9113 s6.9.1 maximum flow-control window size and stream ID (2^31 - 1). -/
def NGHTTP2_MAX_WINDOW_SIZE : Nat := 2147483647

/-- RFC 9113 s6.5.2 default initial flow-control window size (65,535 octets). -/
def NGHTTP2_INITIAL_WINDOW_SIZE : Nat := 65535

/-- Result of processing a WINDOW_UPDATE frame (M01). -/
structure M01WindowResult where
  winNext : Nat
  accepted : Bool
  flowControlError : Bool
  protoError : Bool
  deriving Repr, DecidableEq

/-- Clean M01 WINDOW_UPDATE evaluator (nghttp2 v1.72.0, lib/nghttp2_session.c L4971-4982):
    rejects `inc == 0` with PROTOCOL_ERROR and rejects `NGHTTP2_MAX_WINDOW_SIZE - inc < win`
    (equivalently `win + inc > 2^31 - 1`) with FLOW_CONTROL_ERROR. -/
def m01WindowUpdateClean (win inc : Nat) : M01WindowResult :=
  match decide (inc = 0) with
  | true =>
      { winNext := win, accepted := false, flowControlError := false, protoError := true }
  | false =>
      match decide (inc ≤ NGHTTP2_MAX_WINDOW_SIZE) with
      | false =>
          { winNext := win, accepted := false, flowControlError := true, protoError := false }
      | true =>
          match decide (win ≤ NGHTTP2_MAX_WINDOW_SIZE - inc) with
          | true =>
              { winNext := win + inc, accepted := true, flowControlError := false, protoError := false }
          | false =>
              { winNext := win, accepted := false, flowControlError := true, protoError := false }

/-- Reverted M01 WINDOW_UPDATE evaluator (Mutant M01): drops the `NGHTTP2_MAX_WINDOW_SIZE - inc < win`
    overflow guard, allowing `win + inc > 2^31 - 1` (signed 32-bit overflow in C11). -/
def m01WindowUpdateReverted (win inc : Nat) : M01WindowResult :=
  match decide (inc = 0) with
  | true =>
      { winNext := win, accepted := false, flowControlError := false, protoError := true }
  | false =>
      { winNext := win + inc, accepted := true, flowControlError := false, protoError := false }

/-- Operational state for M01 connection/stream flow-control window tracking. -/
structure FlowWinState where
  win : Nat
  overflowed : Bool
  deriving Repr, DecidableEq

def flowWinInit (initWin : Nat) (s : FlowWinState) : Prop :=
  initWin ≤ NGHTTP2_MAX_WINDOW_SIZE ∧
  s = { win := initWin, overflowed := false }

inductive FlowWinStepClean : FlowWinState → FlowWinState → Prop where
  | update (s : FlowWinState) (inc : Nat) :
      FlowWinStepClean s {
        win := (m01WindowUpdateClean s.win inc).winNext
        overflowed := s.overflowed ||
          decide ((m01WindowUpdateClean s.win inc).winNext > NGHTTP2_MAX_WINDOW_SIZE)
      }

inductive FlowWinStepReverted : FlowWinState → FlowWinState → Prop where
  | update (s : FlowWinState) (inc : Nat) :
      FlowWinStepReverted s {
        win := (m01WindowUpdateReverted s.win inc).winNext
        overflowed := s.overflowed ||
          decide ((m01WindowUpdateReverted s.win inc).winNext > NGHTTP2_MAX_WINDOW_SIZE)
      }

def flowWinSysClean (initWin : Nat) : TransSys FlowWinState :=
  { init := flowWinInit initWin, step := FlowWinStepClean }

def flowWinSysReverted (initWin : Nat) : TransSys FlowWinState :=
  { init := flowWinInit initWin, step := FlowWinStepReverted }

/-- Result of validating a newly opened client-initiated stream ID on a server session (M02). -/
structure M02StreamIdResult where
  lastSidNext : Nat
  accepted : Bool
  protoError : Bool
  deriving Repr, DecidableEq

/-- Clean M02 validator (nghttp2 v1.72.0, `session_is_new_peer_stream_id` L136-141):
    accepts strictly odd client stream IDs in `[1, 2^31 - 1]` with `lastSid < sid`. -/
def m02AcceptClientStreamClean (lastSid sid : Nat) : M02StreamIdResult :=
  let valid :=
    decide (sid ≥ 1) &&
    decide (sid ≤ NGHTTP2_MAX_WINDOW_SIZE) &&
    decide (sid % 2 = 1) &&
    decide (lastSid < sid)
  match valid with
  | true => { lastSidNext := sid, accepted := true, protoError := false }
  | false => { lastSidNext := lastSid, accepted := false, protoError := true }

/-- Reverted M02 validator (Mutant M02): drops `session->last_recv_stream_id < stream_id`
    strict monotonicity check, accepting out-of-order / replayed lower odd stream IDs. -/
def m02AcceptClientStreamReverted (lastSid sid : Nat) : M02StreamIdResult :=
  let valid :=
    decide (sid ≥ 1) &&
    decide (sid ≤ NGHTTP2_MAX_WINDOW_SIZE) &&
    decide (sid % 2 = 1)
  match valid with
  | true => { lastSidNext := sid, accepted := true, protoError := false }
  | false => { lastSidNext := lastSid, accepted := false, protoError := true }

end Nghttp2CodeCert.Spec
