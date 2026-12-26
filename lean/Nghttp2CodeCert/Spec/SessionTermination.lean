/-
  Nghttp2CodeCert — Pillar 1 Tier-2 Models: Session Termination (H01) & HTTP/1.1 Upgrade Smuggling (H02)
  Targets:
    H01: CVE-2026-27135 (GHSA-6933-cjhr-5qg6, lib/nghttp2_session.c NGHTTP2_IB_IGN_ALL checks &
         L6895-L6903 NGHTTP2_IB_FRAME_SIZE_ERROR assert(iframe->state == NGHTTP2_IB_IGN_ALL))
    H02: CVE-2026-58055 (src/shrpx_https_upstream.cc & src/shrpx_downstream.cc Upgrade + CL/TE)
-/
import Vendor.ConstellationCoreSingle
import Nghttp2CodeCert.Spec.SecuritySpec

namespace Nghttp2CodeCert.Spec

open ConstellationCore.Protocol
open ConstellationCore.WireJson
open ConstellationCore.ByteSec

/-- Minimum RFC 9113 SETTINGS_MAX_FRAME_SIZE (16,384 octets). -/
def NGHTTP2_MIN_MAX_FRAME_SIZE : Nat := 16384

/-- Maximum RFC 9113 SETTINGS_MAX_FRAME_SIZE (2^24 - 1 = 16,777,215 octets). -/
def NGHTTP2_MAX_FRAME_SIZE_CAP : Nat := 16777215

/-- HTTP/2 inbound frame parser state abstracting nghttp2_inbound_state. -/
inductive InboundState where
  | readHead
  | frameSizeError
  | ignAll
  deriving Repr, DecidableEq

/-- Result of processing one inbound HTTP/2 frame in nghttp2_session_mem_recv2. -/
structure H01FrameResult where
  nextState : InboundState
  frameAccepted : Bool
  assertCrash : Bool
  deriving Repr, DecidableEq

/-- Decode a 24-bit big-endian HTTP/2 frame length from the first 3 wire header octets using WireJson.readBE32. -/
def ng2DecodeFrameLen24 (b0 b1 b2 : Nat) : Option Nat :=
  readBE32 [0, b0, b1, b2]

/-- Shared symmetric crash observer for `lib/nghttp2_session.c:6903`:
    `assert(iframe->state == NGHTTP2_IB_IGN_ALL)` fires iff the parser enters `NGHTTP2_IB_FRAME_SIZE_ERROR`
    after `NGHTTP2_GOAWAY_TERM_ON_SEND` was already latched (`terminated = true`), causing
    `session_handle_frame_size_error` to return 0 early without setting `NGHTTP2_IB_IGN_ALL`. -/
def h01ObserveAssertCrash (terminated : Bool) (postState : InboundState) : Bool :=
  terminated && decide (postState = .frameSizeError)

/-- Clean H01 step (nghttp2 v1.72.0): checks `iframe->state == NGHTTP2_IB_IGN_ALL` before reading trailing frames.
    `malformedTypeSize` models frame-type-specific size violations (e.g., PING len != 8 at L6184) that enter
    `NGHTTP2_IB_FRAME_SIZE_ERROR` (L6895). -/
def h01EvalFrameClean (terminated : Bool) (frameLen maxFrameSize : Nat)
    (malformedTypeSize : Bool) : H01FrameResult :=
  match terminated with
  | true =>
      -- NGHTTP2_IB_IGN_ALL short-circuits immediately; trailing frames never reach IB_FRAME_SIZE_ERROR.
      let st := InboundState.ignAll
      { nextState := st, frameAccepted := false, assertCrash := h01ObserveAssertCrash true st }
  | false =>
      match malformedTypeSize with
      | true =>
          -- On non-terminated session, session_handle_frame_size_error sets NGHTTP2_IB_IGN_ALL cleanly before L6903.
          let st := InboundState.ignAll
          { nextState := st, frameAccepted := false, assertCrash := h01ObserveAssertCrash false st }
      | false =>
          match decide (frameLen ≤ maxFrameSize) with
          | true =>
              let st := InboundState.readHead
              { nextState := st, frameAccepted := true, assertCrash := h01ObserveAssertCrash false st }
          | false =>
              -- L5829-5841: length > max_frame_size terminates session directly to NGHTTP2_IB_IGN_ALL.
              let st := InboundState.ignAll
              { nextState := st, frameAccepted := false, assertCrash := h01ObserveAssertCrash false st }

/-- Reverted H01 step (CVE-2026-27135): missing `if (iframe->state == NGHTTP2_IB_IGN_ALL)` resets `iframe->state`
    to `NGHTTP2_IB_READ_HEAD` while `NGHTTP2_GOAWAY_TERM_ON_SEND` remains set:
    - a malformed-size frame (e.g., PING len != 8) enters `NGHTTP2_IB_FRAME_SIZE_ERROR` and crashes at L6903 `assert`;
    - a valid-size frame (`<= maxFrameSize`) is wrongly accepted after termination;
    - an oversized frame (`> maxFrameSize`) returns early at L5829-5841 without reaching L6903. -/
def h01EvalFrameReverted (terminated : Bool) (frameLen maxFrameSize : Nat)
    (malformedTypeSize : Bool) : H01FrameResult :=
  match terminated with
  | true =>
      match decide (frameLen ≤ maxFrameSize) with
      | false =>
          let st := InboundState.readHead
          { nextState := st, frameAccepted := false, assertCrash := h01ObserveAssertCrash true st }
      | true =>
          match malformedTypeSize with
          | true =>
              -- Reaches L6895 NGHTTP2_IB_FRAME_SIZE_ERROR while GOAWAY_TERM_ON_SEND is already set -> L6903 SIGABRT!
              let st := InboundState.frameSizeError
              { nextState := st, frameAccepted := false, assertCrash := h01ObserveAssertCrash true st }
          | false =>
              -- Buggy: continues accepting frames after nghttp2_session_terminate_session.
              let st := InboundState.readHead
              { nextState := st, frameAccepted := true, assertCrash := h01ObserveAssertCrash true st }
  | false =>
      h01EvalFrameClean false frameLen maxFrameSize malformedTypeSize

/-- Operational state for ConstellationCore.Protocol.TransSys modeling post-termination frame ingestion. -/
structure TermSessionState where
  terminated : Bool
  iframeState : InboundState
  lastFrameLen : Nat
  maxFrameSize : Nat
  lastAccepted : Bool
  assertCrash : Bool
  deriving Repr, DecidableEq

/-- Initial session state before any frames arrive (maxFrameSize >= 16384). -/
def termSessionInit (maxFrameSize : Nat) (s : TermSessionState) : Prop :=
  maxFrameSize ≥ NGHTTP2_MIN_MAX_FRAME_SIZE ∧
  s = {
    terminated := false
    iframeState := .readHead
    lastFrameLen := 0
    maxFrameSize := maxFrameSize
    lastAccepted := false
    assertCrash := false
  }

/-- Clean operational transition relation (nghttp2 v1.72.0): latches `terminated` whenever `nextState == .ignAll`
    and updates `assertCrash` via the shared symmetric observer. -/
inductive TermStepClean : TermSessionState → TermSessionState → Prop where
  | terminate (s : TermSessionState) :
      TermStepClean s {
        s with
        terminated := true
        iframeState := .ignAll
        lastAccepted := false
      }
  | recvFrame (s : TermSessionState) (frameLen : Nat) (malformedTypeSize : Bool) :
      TermStepClean s {
        s with
        terminated := s.terminated ||
          decide ((h01EvalFrameClean s.terminated frameLen s.maxFrameSize malformedTypeSize).nextState = .ignAll)
        iframeState := (h01EvalFrameClean s.terminated frameLen s.maxFrameSize malformedTypeSize).nextState
        lastFrameLen := frameLen
        lastAccepted := (h01EvalFrameClean s.terminated frameLen s.maxFrameSize malformedTypeSize).frameAccepted
        assertCrash := s.assertCrash ||
          (h01EvalFrameClean s.terminated frameLen s.maxFrameSize malformedTypeSize).assertCrash
      }

/-- Reverted operational transition relation (CVE-2026-27135): identical observer expression, reverted evaluator. -/
inductive TermStepReverted : TermSessionState → TermSessionState → Prop where
  | terminate (s : TermSessionState) :
      TermStepReverted s {
        s with
        terminated := true
        iframeState := .readHead
        lastAccepted := false
      }
  | recvFrame (s : TermSessionState) (frameLen : Nat) (malformedTypeSize : Bool) :
      TermStepReverted s {
        s with
        terminated := s.terminated ||
          decide ((h01EvalFrameReverted s.terminated frameLen s.maxFrameSize malformedTypeSize).nextState = .ignAll)
        iframeState := (h01EvalFrameReverted s.terminated frameLen s.maxFrameSize malformedTypeSize).nextState
        lastFrameLen := frameLen
        lastAccepted := (h01EvalFrameReverted s.terminated frameLen s.maxFrameSize malformedTypeSize).frameAccepted
        assertCrash := s.assertCrash ||
          (h01EvalFrameReverted s.terminated frameLen s.maxFrameSize malformedTypeSize).assertCrash
      }

def termSysClean (maxFrameSize : Nat) : TransSys TermSessionState :=
  { init := termSessionInit maxFrameSize, step := TermStepClean }

def termSysReverted (maxFrameSize : Nat) : TransSys TermSessionState :=
  { init := termSessionInit maxFrameSize, step := TermStepReverted }

/-- Result of evaluating an HTTP/1.1 frontend request in nghttpx (CVE-2026-58055). -/
structure H02UpgradeResult where
  rejected : Bool
  fwdKeepAlive : Bool
  bodyDesync : Bool
  deriving Repr, DecidableEq

/-- Shared symmetric smuggling observer used identically by clean and reverted H02 evaluators:
    keep-alive forwarding of an Upgrade request carrying a body framing header causes backend desync. -/
def h02ObserveBodyDesync (isUpgrade hasCl hasTe fwdKeepAlive : Bool) (clVal : Nat) : Bool :=
  fwdKeepAlive && isUpgrade && (hasTe || hasCl || decide (clVal > 0))

/-- Clean H02 evaluator (nghttp2 v1.72.0 / ab28105c4a01):
    `shrpx_https_upstream.cc` rejects Upgrade + (Content-Length or Transfer-Encoding),
    and `shrpx_downstream.cc` forbids keep-alive reuse on upgraded / blocked-body streams. -/
def h02EvalUpgradeClean (isUpgrade hasCl hasTe keepAlive : Bool) (clVal : Nat) : H02UpgradeResult :=
  let conflict := isUpgrade && (hasTe || hasCl || decide (clVal > 0))
  match conflict with
  | true =>
      let fwd := false
      { rejected := true, fwdKeepAlive := fwd, bodyDesync := h02ObserveBodyDesync isUpgrade hasCl hasTe fwd clVal }
  | false =>
      match isUpgrade with
      | true =>
          let fwd := false
          { rejected := false, fwdKeepAlive := fwd, bodyDesync := h02ObserveBodyDesync true hasCl hasTe fwd clVal }
      | false =>
          let fwd := keepAlive
          { rejected := false, fwdKeepAlive := fwd, bodyDesync := h02ObserveBodyDesync false hasCl hasTe fwd clVal }

/-- Reverted H02 evaluator (CVE-2026-58055): omits Upgrade + CL/TE check in `htp_hdrs_completecb`,
    forwarding an Upgrade request carrying `Content-Length` or `Transfer-Encoding` onto a keep-alive backend. -/
def h02EvalUpgradeReverted (isUpgrade hasCl hasTe keepAlive : Bool) (clVal : Nat) : H02UpgradeResult :=
  let fwd := keepAlive
  { rejected := false, fwdKeepAlive := fwd, bodyDesync := h02ObserveBodyDesync isUpgrade hasCl hasTe fwd clVal }

/-- Combined header-framing hygiene check reusing `ConstellationCore.ByteSec.noCrLfInject`. -/
def h02EvalUpgradeWithHeaderClean (headerBytes : List Nat)
    (isUpgrade hasCl hasTe keepAlive : Bool) (clVal : Nat) : H02UpgradeResult :=
  match noCrLfInject headerBytes with
  | false => { rejected := true, fwdKeepAlive := false, bodyDesync := false }
  | true => h02EvalUpgradeClean isUpgrade hasCl hasTe keepAlive clVal

end Nghttp2CodeCert.Spec
