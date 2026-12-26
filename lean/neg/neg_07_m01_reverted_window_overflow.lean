import Nghttp2CodeCert

open Nghttp2CodeCert.Spec
open Nghttp2CodeCert.BugInjection.Mutants.M01

-- Must FAIL: reverted M01 lets flow-control window overflow 2^31 - 1.
theorem neg_m01_false :
    (m01WindowUpdateReverted attackWin attackInc).winNext ≤ NGHTTP2_MAX_WINDOW_SIZE := by
  decide
