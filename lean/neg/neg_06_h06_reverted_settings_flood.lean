import Nghttp2CodeCert

open Nghttp2CodeCert.Spec
open Nghttp2CodeCert.BugInjection.Historical.H06

-- Must FAIL: reverted H06 accepts 2048 SETTINGS entries when max_settings=32.
theorem neg_h06_false :
    (h06EvalSettingsReverted attackPayloadBytes maxSettingsWitness).accepted = false := by
  decide
