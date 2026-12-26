import Nghttp2CodeCert.BugInjection.Historical.H06.Witness
import Nghttp2CodeCert.Proofs.FrameDoSBudgetsProofs

namespace Nghttp2CodeCert.BugInjection.Historical.H06

open Nghttp2CodeCert.Spec
open ConstellationCore.BugCert

theorem clean_accepts_benign_settings :
    (h06EvalSettingsClean benignPayloadBytes maxSettingsWitness).accepted = true ∧
    (h06EvalSettingsClean benignPayloadBytes maxSettingsWitness).nEntries = 4 :=
  ⟨rfl, rfl⟩

theorem clean_rejects_flood_settings :
    (h06EvalSettingsClean attackPayloadBytes maxSettingsWitness).accepted = false ∧
    (h06EvalSettingsClean attackPayloadBytes maxSettingsWitness).enhanceYourCalm = true :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy :
    (fun n => !(h06EvalSettingsClean n maxSettingsWitness).accepted) ≠
    (fun n => !(h06EvalSettingsReverted n maxSettingsWitness).accepted) :=
  clean_ne_buggy_of_bool_witness
    (fun n => !(h06EvalSettingsClean n maxSettingsWitness).accepted)
    (fun n => !(h06EvalSettingsReverted n maxSettingsWitness).accepted)
    attackPayloadBytes rfl rfl

end Nghttp2CodeCert.BugInjection.Historical.H06
