import Nghttp2CodeCert.BugInjection.Mutants.M01.Witness
import Nghttp2CodeCert.Proofs.FlowControlAndIdsProofs

namespace Nghttp2CodeCert.BugInjection.Mutants.M01

open Nghttp2CodeCert.Spec
open ConstellationCore.BugCert

theorem clean_accepts_benign_update :
    (m01WindowUpdateClean benignWin benignInc).accepted = true ∧
    (m01WindowUpdateClean benignWin benignInc).winNext = 66559 :=
  ⟨rfl, rfl⟩

theorem clean_rejects_overflow_update :
    (m01WindowUpdateClean attackWin attackInc).accepted = false ∧
    (m01WindowUpdateClean attackWin attackInc).flowControlError = true :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy :
    (fun inc => !(m01WindowUpdateClean attackWin inc).accepted) ≠
    (fun inc => !(m01WindowUpdateReverted attackWin inc).accepted) :=
  clean_ne_buggy_of_bool_witness
    (fun inc => !(m01WindowUpdateClean attackWin inc).accepted)
    (fun inc => !(m01WindowUpdateReverted attackWin inc).accepted)
    attackInc rfl rfl

end Nghttp2CodeCert.BugInjection.Mutants.M01
