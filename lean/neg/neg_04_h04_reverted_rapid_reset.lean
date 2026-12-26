import Nghttp2CodeCert

open Nghttp2CodeCert.Spec
open Nghttp2CodeCert.BugInjection.Historical.H04

-- Must FAIL: reverted H04 fails to emit GOAWAY at rstBudget exhaustion.
theorem neg_h04_false :
    (h04StepRstReverted attackRstCnt rstBudgetWitness).goawaySent = true := by
  decide
