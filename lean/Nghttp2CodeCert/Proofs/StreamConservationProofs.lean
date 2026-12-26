/-
  Nghttp2CodeCert — Pillar 3 Proofs: Stream & Outbound Header-Item Conservation (H05)
  Pure-Init Lean 4.37.0 | 0 Mathlib | 0 sorry | axioms <= {propext}
-/
import Vendor.ConstellationCoreSingle
import Nghttp2CodeCert.Spec.StreamConservation

namespace Nghttp2CodeCert.Proofs

open Nghttp2CodeCert.Spec
open ConstellationCore.Protocol

/-- Helper: if `pend ≤ k + 1` and `pend ≠ k + 1`, then `pend ≤ k`. -/
private theorem le_of_le_succ_ne {pend k : Nat} (hle : pend ≤ k + 1) (hne : pend ≠ k + 1) :
    pend ≤ k :=
  Nat.le_of_lt_succ (Nat.lt_of_le_of_ne hle hne)

/-- H05 functional soundness: `h05TeardownClean` satisfies tightened Tier-1 `StreamLeakConservation`
    for both fatal (`closeCbFatal = true`) and non-fatal stream-close callbacks. -/
theorem h05_teardown_clean_sound (created live freed pend : Nat) (closeCbFatal : Bool) :
    let r := h05TeardownClean live freed pend closeCbFatal
    StreamLeakConservation created live freed pend r.liveNext r.freedNext r.pendNext := by
  dsimp only []
  intro hLivePos hSum hPendLe
  cases live with
  | zero =>
      exact False.elim (Nat.not_lt_zero 0 hLivePos)
  | succ k =>
      dsimp only [h05TeardownClean]
      have hSumNext : k + (freed + 1) = created := by
        rw [← hSum, Nat.add_assoc, Nat.add_comm 1 freed]
      cases hEq : decide (pend = k + 1) with
      | true =>
          have hPendEq : pend = k + 1 := of_decide_eq_true hEq
          have hPendSub : pend - 1 = k := by
            rw [hPendEq]
            exact Nat.add_sub_cancel k 1
          refine ⟨rfl, rfl, hSumNext, ?_, ?_⟩
          · rw [hPendSub]
            exact Nat.le_refl k
          · intro hLiveOne
            have hk0 : k = 0 := Nat.succ.inj hLiveOne
            rw [hPendSub, hk0]
            exact ⟨rfl, rfl⟩
      | false =>
          have hNe : pend ≠ k + 1 := of_decide_eq_false hEq
          have hPendNextLe : pend ≤ k := le_of_le_succ_ne hPendLe hNe
          refine ⟨rfl, rfl, hSumNext, hPendNextLe, ?_⟩
          · intro hLiveOne
            have hk0 : k = 0 := Nat.succ.inj hLiveOne
            rw [hk0] at hPendNextLe ⊢
            exact ⟨rfl, Nat.eq_zero_of_le_zero hPendNextLe⟩

/-- H05 operational invariant over `streamMemSysClean`. -/
def StreamMemInv (s : StreamMemState) : Prop :=
  s.live + s.freed = s.created ∧ s.pend ≤ s.live ∧ s.leaked = false

theorem h05_stream_mem_sys_inv_preserved (created initPend : Nat) :
    InvPreserved (streamMemSysClean created initPend) StreamMemInv := by
  refine ⟨?_, ?_⟩
  · intro s hInit
    rcases hInit with ⟨_, hPendLe, rfl⟩
    exact ⟨Nat.add_zero created, hPendLe, rfl⟩
  · intro s s' hInv hStep
    rcases hInv with ⟨hSum, hPendLe, hNoLeak⟩
    cases hStep with
    | teardown closeCbFatal hLive =>
        have hSafe := h05_teardown_clean_sound s.created s.live s.freed s.pend closeCbFatal hLive hSum hPendLe
        have hPendNextLe :
            (h05TeardownClean s.live s.freed s.pend closeCbFatal).pendNext ≤
            (h05TeardownClean s.live s.freed s.pend closeCbFatal).liveNext := hSafe.2.2.2.1
        have hDecFalse :
            decide ((h05TeardownClean s.live s.freed s.pend closeCbFatal).pendNext >
                    (h05TeardownClean s.live s.freed s.pend closeCbFatal).liveNext) = false :=
          decide_eq_false (Nat.not_lt.mpr hPendNextLe)
        have hLk :
            (s.leaked || decide ((h05TeardownClean s.live s.freed s.pend closeCbFatal).pendNext >
                                 (h05TeardownClean s.live s.freed s.pend closeCbFatal).liveNext)) = false := by
          rw [hNoLeak, hDecFalse]; rfl
        exact ⟨hSafe.2.2.1, hPendNextLe, hLk⟩

/-- H05 reachability conservation: every state reachable in `streamMemSysClean` conserves streams with zero leaks. -/
theorem h05_stream_mem_all_reachable_safe (created initPend : Nat) (s : StreamMemState)
    (hReach : Reachable (streamMemSysClean created initPend) s) :
    s.live + s.freed = s.created ∧ s.pend ≤ s.live ∧ s.leaked = false ∧
    (s.live = 0 → s.pend = 0 ∧ s.freed = s.created) := by
  have hInv := inv_holds_all_reachable (streamMemSysClean created initPend) StreamMemInv
    (h05_stream_mem_sys_inv_preserved created initPend) s hReach
  rcases hInv with ⟨hSum, hPendLe, hNoLeak⟩
  refine ⟨hSum, hPendLe, hNoLeak, ?_⟩
  intro hZero
  rw [hZero] at hSum hPendLe
  rw [Nat.zero_add] at hSum
  exact ⟨Nat.eq_zero_of_le_zero hPendLe, hSum⟩

end Nghttp2CodeCert.Proofs
