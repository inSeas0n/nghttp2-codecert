import Nghttp2CodeCert.BugInjection.Historical.H01.Witness

namespace Nghttp2CodeCert.BugInjection.Historical.H01

open Nghttp2CodeCert.Spec
open ConstellationCore.Protocol

theorem buggy_not_safe :
    let r := h01EvalFrameReverted true attackMalformedPingLen maxFrame true
    ¬ PostTermFrameSafe true r.frameAccepted r.assertCrash attackMalformedPingLen maxFrame := by
  dsimp only []
  intro hSafe
  exact Bool.noConfusion hSafe.1

theorem buggy_reach_crash :
    Reachable (termSysReverted maxFrame) stateAfterCrashReverted ∧
    ¬ PostTermFrameSafe stateAfterCrashReverted.terminated
        stateAfterCrashReverted.lastAccepted
        stateAfterCrashReverted.assertCrash
        stateAfterCrashReverted.lastFrameLen
        stateAfterCrashReverted.maxFrameSize := by
  refine ⟨?_, ?_⟩
  · have h0 : Reachable (termSysReverted maxFrame) initState :=
      Reachable.init ⟨Nat.le_refl maxFrame, rfl⟩
    have h1 : Reachable (termSysReverted maxFrame) stateAfterTermReverted :=
      Reachable.step h0 (TermStepReverted.terminate initState)
    exact Reachable.step h1 (TermStepReverted.recvFrame stateAfterTermReverted attackMalformedPingLen true)
  · intro hSafe
    exact Bool.noConfusion hSafe.1

end Nghttp2CodeCert.BugInjection.Historical.H01
