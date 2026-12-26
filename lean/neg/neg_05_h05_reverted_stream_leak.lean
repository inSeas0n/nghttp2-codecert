import Nghttp2CodeCert

open Nghttp2CodeCert.Spec
open Nghttp2CodeCert.BugInjection.Historical.H05

-- Must FAIL: reverted H05 leaks pend=1 when live drops to 0 on fatal close callback.
theorem neg_h05_false :
    (h05TeardownReverted attackLive attackFreed attackPend true).pendNext ≤
    (h05TeardownReverted attackLive attackFreed attackPend true).liveNext := by
  decide
