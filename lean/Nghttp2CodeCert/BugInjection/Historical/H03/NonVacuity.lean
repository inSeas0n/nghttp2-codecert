import Nghttp2CodeCert.BugInjection.Historical.H03.Witness
import Nghttp2CodeCert.Proofs.FrameDoSBudgetsProofs

namespace Nghttp2CodeCert.BugInjection.Historical.H03

open Nghttp2CodeCert.Spec
open ConstellationCore.BugCert

theorem clean_accepts_within_budget :
    (h03StepContClean benignSeen maxContWitness false).accepted = true ∧
    (h03StepContClean benignSeen maxContWitness false).contNext = 5 :=
  ⟨rfl, rfl⟩

theorem clean_rejects_over_budget_reset :
    (h03StepContClean attackSeen maxContWitness true).accepted = false ∧
    (h03StepContClean attackSeen maxContWitness true).contNext = maxContWitness :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy :
    (fun seen => decide ((h03StepContClean seen maxContWitness true).contNext ≤ maxContWitness)) ≠
    (fun seen => decide ((h03StepContReverted seen maxContWitness true).contNext ≤ maxContWitness)) :=
  clean_ne_buggy_of_bool_witness
    (fun seen => decide ((h03StepContClean seen maxContWitness true).contNext ≤ maxContWitness))
    (fun seen => decide ((h03StepContReverted seen maxContWitness true).contNext ≤ maxContWitness))
    attackSeen rfl rfl

end Nghttp2CodeCert.BugInjection.Historical.H03
