import Nghttp2CodeCert.BugInjection.Historical.H04.Witness
import Nghttp2CodeCert.Proofs.FrameDoSBudgetsProofs

namespace Nghttp2CodeCert.BugInjection.Historical.H04

open Nghttp2CodeCert.Spec
open ConstellationCore.BugCert

theorem clean_accepts_benign_rst :
    (h04StepRstClean benignRstCnt rstBudgetWitness).accepted = true ∧
    (h04StepRstClean benignRstCnt rstBudgetWitness).goawaySent = false :=
  ⟨rfl, rfl⟩

theorem clean_triggers_goaway_at_budget :
    (h04StepRstClean attackRstCnt rstBudgetWitness).accepted = false ∧
    (h04StepRstClean attackRstCnt rstBudgetWitness).goawaySent = true :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy :
    (fun cnt => (h04StepRstClean cnt rstBudgetWitness).goawaySent) ≠
    (fun cnt => (h04StepRstReverted cnt rstBudgetWitness).goawaySent) :=
  clean_ne_buggy_of_bool_witness
    (fun cnt => (h04StepRstClean cnt rstBudgetWitness).goawaySent)
    (fun cnt => (h04StepRstReverted cnt rstBudgetWitness).goawaySent)
    attackRstCnt rfl rfl

end Nghttp2CodeCert.BugInjection.Historical.H04
