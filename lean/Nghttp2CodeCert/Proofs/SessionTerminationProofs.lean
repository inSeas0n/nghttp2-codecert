/-
  Nghttp2CodeCert — Pillar 1 Proofs: Session Termination (H01) & HTTP/1.1 Upgrade Smuggling (H02)
  Pure-Init Lean 4.37.0 | 0 Mathlib | 0 sorry | axioms <= {propext}
-/
import Vendor.ConstellationCoreSingle
import Nghttp2CodeCert.Spec.SessionTermination

namespace Nghttp2CodeCert.Proofs

open Nghttp2CodeCert.Spec
open ConstellationCore.Protocol
open ConstellationCore.WireJson
open ConstellationCore.ByteSec

/-- H01 functional soundness: `h01EvalFrameClean` satisfies unconditional Tier-1 `PostTermFrameSafe`. -/
theorem h01_eval_frame_clean_sound (terminated : Bool) (frameLen maxFrameSize : Nat)
    (malformedTypeSize : Bool) :
    let r := h01EvalFrameClean terminated frameLen maxFrameSize malformedTypeSize
    PostTermFrameSafe terminated r.frameAccepted r.assertCrash frameLen maxFrameSize := by
  cases terminated with
  | true =>
      exact ⟨rfl, fun _ => rfl, fun h => Bool.noConfusion h⟩
  | false =>
      cases malformedTypeSize with
      | true =>
          exact ⟨rfl, fun h => Bool.noConfusion h, fun h => Bool.noConfusion h⟩
      | false =>
          dsimp only [h01EvalFrameClean]
          cases hle : decide (frameLen ≤ maxFrameSize) with
          | true =>
              exact ⟨rfl, fun h => Bool.noConfusion h, fun _ => of_decide_eq_true hle⟩
          | false =>
              exact ⟨rfl, fun h => Bool.noConfusion h, fun h => Bool.noConfusion h⟩

/-- H01 never triggers an assertion crash for any inputs. -/
theorem h01_eval_frame_clean_no_crash (terminated : Bool) (frameLen maxFrameSize : Nat)
    (malformedTypeSize : Bool) :
    (h01EvalFrameClean terminated frameLen maxFrameSize malformedTypeSize).assertCrash = false :=
  (h01_eval_frame_clean_sound terminated frameLen maxFrameSize malformedTypeSize).1

/-- H01 post-termination frame rejection: once terminated, `frameAccepted = false` and `nextState = .ignAll`. -/
theorem h01_post_term_rejects_and_stays_ign (frameLen maxFrameSize : Nat) (malformedTypeSize : Bool) :
    let r := h01EvalFrameClean true frameLen maxFrameSize malformedTypeSize
    r.frameAccepted = false ∧ r.assertCrash = false ∧ r.nextState = .ignAll :=
  ⟨rfl, rfl, rfl⟩

/-- H01 operational invariant over `ConstellationCore.Protocol.TransSys` (`termSysClean`). -/
def TermInv (s : TermSessionState) : Prop :=
  s.assertCrash = false ∧
  (s.terminated = true → s.iframeState = .ignAll ∧ s.lastAccepted = false) ∧
  (s.lastAccepted = true → s.lastFrameLen ≤ s.maxFrameSize)

/-- H01 `TermInv` is preserved by every transition of `termSysClean` (including latching `terminated` on error). -/
theorem h01_term_sys_inv_preserved (maxFrameSize : Nat) :
    InvPreserved (termSysClean maxFrameSize) TermInv := by
  refine ⟨?_, ?_⟩
  · intro s hInit
    rcases hInit with ⟨_, rfl⟩
    exact ⟨rfl, fun h => Bool.noConfusion h, fun h => Bool.noConfusion h⟩
  · intro s s' hInv hStep
    rcases hInv with ⟨hNoCrash, hTerm, _⟩
    cases hStep with
    | terminate =>
        exact ⟨hNoCrash, fun _ => ⟨rfl, rfl⟩, fun h => Bool.noConfusion h⟩
    | recvFrame frameLen malformedTypeSize =>
        cases ht : s.terminated with
        | true =>
            have hNC : (s.assertCrash || (h01EvalFrameClean true frameLen s.maxFrameSize malformedTypeSize).assertCrash) = false := by
              rw [hNoCrash]; rfl
            exact ⟨hNC, fun _ => ⟨rfl, rfl⟩, fun h => Bool.noConfusion h⟩
        | false =>
            cases malformedTypeSize with
            | true =>
                dsimp only [TermInv, h01EvalFrameClean, h01ObserveAssertCrash]
                have hNC : (s.assertCrash || false) = false := by rw [hNoCrash]; rfl
                exact ⟨hNC, fun _ => ⟨rfl, rfl⟩, fun h => Bool.noConfusion h⟩
            | false =>
                have hEval : ∀ b : Bool,
                    decide (frameLen ≤ s.maxFrameSize) = b →
                    h01EvalFrameClean false frameLen s.maxFrameSize false =
                    (match b with
                     | true => { nextState := .readHead, frameAccepted := true, assertCrash := false }
                     | false => { nextState := .ignAll, frameAccepted := false, assertCrash := false }) := by
                  intro b hb
                  unfold h01EvalFrameClean h01ObserveAssertCrash
                  rw [hb]
                  cases b <;> rfl
                rcases Bool.eq_false_or_eq_true (decide (frameLen ≤ s.maxFrameSize)) with hle | hle
                · have hr := hEval true hle
                  dsimp only [TermInv]
                  rw [hr]
                  have hNC : (s.assertCrash || false) = false := by rw [hNoCrash]; rfl
                  exact ⟨hNC, fun h => Bool.noConfusion h, fun _ => of_decide_eq_true hle⟩
                · have hr := hEval false hle
                  dsimp only [TermInv]
                  rw [hr]
                  have hNC : (s.assertCrash || false) = false := by rw [hNoCrash]; rfl
                  exact ⟨hNC, fun _ => ⟨rfl, rfl⟩, fun h => Bool.noConfusion h⟩

/-- H01 reachability safety: every state reachable in `termSysClean` satisfies Tier-1 `PostTermFrameSafe`. -/
theorem h01_term_sys_all_reachable_safe (maxFrameSize : Nat) (s : TermSessionState)
    (hReach : Reachable (termSysClean maxFrameSize) s) :
    PostTermFrameSafe s.terminated s.lastAccepted s.assertCrash s.lastFrameLen s.maxFrameSize := by
  have hInv := inv_holds_all_reachable (termSysClean maxFrameSize) TermInv
    (h01_term_sys_inv_preserved maxFrameSize) s hReach
  rcases hInv with ⟨hNoCrash, hTerm, hAcc⟩
  exact ⟨hNoCrash, fun ht => (hTerm ht).2, hAcc⟩

/-- H01 wire-length roundtrip via `ConstellationCore.WireJson.readBE32_writeBE32_roundtrip`. -/
theorem h01_wire_len24_roundtrip (len : Nat) (hLt : len < 16777216) :
    ng2DecodeFrameLen24 ((len / 65536) % 256) ((len / 256) % 256) (len % 256) = some len := by
  have hPow32 : len < 4294967296 := Nat.lt_trans hLt (by decide)
  have hDiv0 : len / 16777216 = 0 := Nat.div_eq_of_lt hLt
  have hEq : [0, (len / 65536) % 256, (len / 256) % 256, len % 256] = writeBE32 len := by
    unfold writeBE32
    rw [hDiv0]
  unfold ng2DecodeFrameLen24
  rw [hEq]
  exact readBE32_writeBE32_roundtrip len hPow32

/-- H02 functional soundness: `h02EvalUpgradeClean` satisfies Tier-1 `UpgradeKeepAliveSafe` universally. -/
theorem h02_eval_upgrade_clean_sound (isUpgrade hasCl hasTe keepAlive : Bool) (clVal : Nat) :
    let r := h02EvalUpgradeClean isUpgrade hasCl hasTe keepAlive clVal
    UpgradeKeepAliveSafe isUpgrade hasCl hasTe keepAlive r.fwdKeepAlive r.bodyDesync clVal := by
  cases isUpgrade with
  | false =>
      dsimp only [h02EvalUpgradeClean, h02ObserveBodyDesync]
      exact ⟨fun h => Bool.noConfusion h, fun hka => hka, by cases keepAlive <;> rfl⟩
  | true =>
      dsimp only [h02EvalUpgradeClean, h02ObserveBodyDesync]
      cases hConf : (hasTe || hasCl || decide (clVal > 0)) with
      | true => exact ⟨fun _ _ => rfl, fun _ => rfl, rfl⟩
      | false => exact ⟨fun _ _ => rfl, fun _ => rfl, rfl⟩

/-- H02 strict rejection: Upgrade + Content-Length or Transfer-Encoding is always rejected cleanly. -/
theorem h02_upgrade_with_cl_or_te_rejected (hasCl hasTe keepAlive : Bool) (clVal : Nat)
    (hBody : hasTe = true ∨ hasCl = true) :
    let r := h02EvalUpgradeClean true hasCl hasTe keepAlive clVal
    r.rejected = true ∧ r.fwdKeepAlive = false ∧ r.bodyDesync = false := by
  cases hBody with
  | inl hte =>
      rw [hte]
      exact ⟨rfl, rfl, rfl⟩
  | inr hcl =>
      rw [hcl]
      cases hasTe with
      | true => exact ⟨rfl, rfl, rfl⟩
      | false => exact ⟨rfl, rfl, rfl⟩

/-- H02 header-hygiene wrapper preserves `UpgradeKeepAliveSafe` and blocks CR/LF injection via `ByteSec.noCrLfInject`. -/
theorem h02_upgrade_with_header_clean_sound (headerBytes : List Nat)
    (isUpgrade hasCl hasTe keepAlive : Bool) (clVal : Nat) :
    let r := h02EvalUpgradeWithHeaderClean headerBytes isUpgrade hasCl hasTe keepAlive clVal
    UpgradeKeepAliveSafe isUpgrade hasCl hasTe keepAlive r.fwdKeepAlive r.bodyDesync clVal ∧
    (r.rejected = false → ∀ b, b ∈ headerBytes → b ≠ 13 ∧ b ≠ 10) := by
  dsimp only [h02EvalUpgradeWithHeaderClean]
  cases hHdr : noCrLfInject headerBytes with
  | false =>
      exact ⟨⟨fun _ _ => rfl, fun _ => rfl, rfl⟩, fun h => Bool.noConfusion h⟩
  | true =>
      exact ⟨h02_eval_upgrade_clean_sound isUpgrade hasCl hasTe keepAlive clVal,
        fun _ => noCrLfInject_sound headerBytes hHdr⟩

end Nghttp2CodeCert.Proofs
