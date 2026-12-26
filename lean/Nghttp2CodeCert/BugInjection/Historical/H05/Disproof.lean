import Nghttp2CodeCert.BugInjection.Historical.H05.Witness

namespace Nghttp2CodeCert.BugInjection.Historical.H05

open Nghttp2CodeCert.Spec
open ConstellationCore.Protocol

theorem buggy_not_safe :
    let r := h05TeardownReverted attackLive attackFreed attackPend true
    ¬ StreamLeakConservation attackCreated attackLive attackFreed attackPend r.liveNext r.freedNext r.pendNext := by
  dsimp only []
  intro hSafe
  have h := hSafe (by decide) rfl (Nat.le_refl 1)
  exact (by decide : ¬ (1 ≤ 0)) h.2.2.2.1

theorem buggy_reach_leak :
    let s1 : StreamMemState := { created := 1, live := 0, freed := 1, pend := 1, leaked := true }
    Reachable (streamMemSysReverted 1 1) s1 ∧ s1.pend > s1.live ∧ s1.leaked = true := by
  dsimp only []
  refine ⟨?_, by decide, rfl⟩
  have h0 : Reachable (streamMemSysReverted 1 1)
      { created := 1, live := 1, freed := 0, pend := 1, leaked := false } :=
    Reachable.init ⟨by decide, Nat.le_refl 1, rfl⟩
  exact Reachable.step h0 (StreamMemStepReverted.teardown _ true (by decide))

end Nghttp2CodeCert.BugInjection.Historical.H05
