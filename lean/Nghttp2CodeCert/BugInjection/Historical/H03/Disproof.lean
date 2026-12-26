import Nghttp2CodeCert.BugInjection.Historical.H03.Witness

namespace Nghttp2CodeCert.BugInjection.Historical.H03

open Nghttp2CodeCert.Spec
open ConstellationCore.Protocol

theorem buggy_not_safe :
    let r := h03StepContReverted attackSeen maxContWitness true
    ¬ ContinuationBudgetSafe attackSeen maxContWitness r.contNext r.accepted := by
  dsimp only []
  intro hSafe
  have h := hSafe (by decide) (Nat.le_refl maxContWitness)
  exact (by decide : ¬ (33 ≤ 32)) h.1

theorem buggy_reach_overflow :
    let s2 : ContBudgetState := { contSeen := 2, maxCont := 1, lastAccepted := true, overflowObserved := true }
    Reachable (contSysReverted 1) s2 ∧ s2.contSeen > s2.maxCont ∧ s2.overflowObserved = true := by
  dsimp only []
  refine ⟨?_, by decide, rfl⟩
  have h0 : Reachable (contSysReverted 1) { contSeen := 0, maxCont := 1, lastAccepted := false, overflowObserved := false } :=
    Reachable.init ⟨by decide, rfl⟩
  have h1 : Reachable (contSysReverted 1) { contSeen := 1, maxCont := 1, lastAccepted := true, overflowObserved := false } :=
    Reachable.step h0 (ContStepReverted.recvCont _ true)
  exact Reachable.step h1 (ContStepReverted.recvCont _ true)

end Nghttp2CodeCert.BugInjection.Historical.H03
