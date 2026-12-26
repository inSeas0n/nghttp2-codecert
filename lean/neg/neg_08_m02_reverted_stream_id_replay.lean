import Nghttp2CodeCert

open Nghttp2CodeCert.Spec
open Nghttp2CodeCert.BugInjection.Mutants.M02

-- Must FAIL: reverted M02 accepts non-monotonic lower odd client stream ID 3 after 5.
theorem neg_m02_false :
    (m02AcceptClientStreamReverted lastSidWitness attackReplayedSid).accepted = false := by
  decide
