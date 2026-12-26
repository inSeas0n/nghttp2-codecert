import Nghttp2CodeCert.BugInjection.Historical.H06.Witness

namespace Nghttp2CodeCert.BugInjection.Historical.H06

open Nghttp2CodeCert.Spec

theorem buggy_not_safe :
    let r := h06EvalSettingsReverted attackPayloadBytes maxSettingsWitness
    ¬ SettingsCapSafe attackPayloadBytes maxSettingsWitness r.nEntries r.accepted := by
  dsimp only []
  intro hSafe
  have h := hSafe rfl
  exact (by decide : ¬ (2048 ≤ 32)) h.2.2.1

end Nghttp2CodeCert.BugInjection.Historical.H06
