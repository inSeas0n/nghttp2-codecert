import Nghttp2CodeCert

open Nghttp2CodeCert.Spec
open Nghttp2CodeCert.BugInjection.Historical.H02

-- Must FAIL: reverted H02 sets fwdKeepAlive=true on Upgrade + Content-Length: 64 over keep-alive.
theorem neg_h02_false :
    (h02EvalUpgradeReverted true true false true attackCl).fwdKeepAlive = false := by
  decide
