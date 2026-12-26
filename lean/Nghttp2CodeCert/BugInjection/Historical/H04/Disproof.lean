import Nghttp2CodeCert.BugInjection.Historical.H04.Witness

namespace Nghttp2CodeCert.BugInjection.Historical.H04

open Nghttp2CodeCert.Spec
open ConstellationCore.Protocol

theorem buggy_not_safe :
    let r := h04StepRstReverted attackRstCnt rstBudgetWitness
    ¬ RapidResetBudgetSafe attackRstCnt rstBudgetWitness r.rstNext r.accepted r.goawaySent := by
  dsimp only []
  intro hSafe
  have h := hSafe (by decide) (Nat.le_refl rstBudgetWitness)
  exact (by decide : ¬ (1001 ≤ 1000)) h.1

theorem buggy_reach_breach :
    let s2 : RstBudgetState := { rstCnt := 2, rstBudget := 1, goawaySent := false, budgetBreached := true }
    Reachable (rstSysReverted 1) s2 ∧ s2.rstCnt > s2.rstBudget ∧ s2.budgetBreached = true := by
  dsimp only []
  refine ⟨?_, by decide, rfl⟩
  have h0 : Reachable (rstSysReverted 1) { rstCnt := 0, rstBudget := 1, goawaySent := false, budgetBreached := false } :=
    Reachable.init ⟨by decide, rfl⟩
  have h1 : Reachable (rstSysReverted 1) { rstCnt := 1, rstBudget := 1, goawaySent := false, budgetBreached := false } :=
    Reachable.step h0 (RstStepReverted.recvRst _)
  exact Reachable.step h1 (RstStepReverted.recvRst _)

end Nghttp2CodeCert.BugInjection.Historical.H04
