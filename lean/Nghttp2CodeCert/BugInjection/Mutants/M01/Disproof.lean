import Nghttp2CodeCert.BugInjection.Mutants.M01.Witness

namespace Nghttp2CodeCert.BugInjection.Mutants.M01

open Nghttp2CodeCert.Spec
open ConstellationCore.Protocol

theorem buggy_not_safe :
    let r := m01WindowUpdateReverted attackWin attackInc
    ¬ FlowWindowSafe attackWin attackInc r.winNext r.accepted := by
  dsimp only []
  intro hSafe
  have h := hSafe (Nat.le_refl NGHTTP2_MAX_WINDOW_SIZE)
  exact (by decide : ¬ (2147483648 ≤ 2147483647)) h.1

theorem buggy_reach_overflow :
    let s1 : FlowWinState := { win := 2147483648, overflowed := true }
    Reachable (flowWinSysReverted NGHTTP2_MAX_WINDOW_SIZE) s1 ∧
    s1.win > NGHTTP2_MAX_WINDOW_SIZE ∧ s1.overflowed = true := by
  dsimp only []
  refine ⟨?_, by decide, rfl⟩
  have h0 : Reachable (flowWinSysReverted NGHTTP2_MAX_WINDOW_SIZE)
      { win := NGHTTP2_MAX_WINDOW_SIZE, overflowed := false } :=
    Reachable.init ⟨Nat.le_refl NGHTTP2_MAX_WINDOW_SIZE, rfl⟩
  exact Reachable.step h0 (FlowWinStepReverted.update _ attackInc)

end Nghttp2CodeCert.BugInjection.Mutants.M01
