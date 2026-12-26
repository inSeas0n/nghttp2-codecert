import Nghttp2CodeCert

open Nghttp2CodeCert.Spec
open Nghttp2CodeCert.BugInjection.Historical.H03

-- Must FAIL: reverted H03 lets contNext exceed maxContWitness (33 > 32).
theorem neg_h03_false :
    (h03StepContReverted attackSeen maxContWitness true).contNext ≤ maxContWitness := by
  decide
