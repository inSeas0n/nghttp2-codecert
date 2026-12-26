import Nghttp2CodeCert

open Nghttp2CodeCert.Spec
open Nghttp2CodeCert.BugInjection.Historical.H01

-- Must FAIL: reverted H01 triggers assertCrash=true on malformed PING (len=1 != 8) after termination.
theorem neg_h01_false :
    (h01EvalFrameReverted true attackMalformedPingLen maxFrame true).assertCrash = false := by
  decide
