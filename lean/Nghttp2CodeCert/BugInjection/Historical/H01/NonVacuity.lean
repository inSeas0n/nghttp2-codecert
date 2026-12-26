import Nghttp2CodeCert.BugInjection.Historical.H01.Witness
import Nghttp2CodeCert.Proofs.SessionTerminationProofs

namespace Nghttp2CodeCert.BugInjection.Historical.H01

open Nghttp2CodeCert.Spec
open ConstellationCore.BugCert

theorem clean_accepts_benign :
    (h01EvalFrameClean false benignLen maxFrame false).frameAccepted = true ∧
    (h01EvalFrameClean false benignLen maxFrame false).assertCrash = false :=
  ⟨rfl, rfl⟩

theorem clean_rejects_post_term_attack :
    (h01EvalFrameClean true attackMalformedPingLen maxFrame true).frameAccepted = false ∧
    (h01EvalFrameClean true attackMalformedPingLen maxFrame true).assertCrash = false :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy :
    (fun len => !(h01EvalFrameClean true len maxFrame true).assertCrash) ≠
    (fun len => !(h01EvalFrameReverted true len maxFrame true).assertCrash) :=
  clean_ne_buggy_of_bool_witness
    (fun len => !(h01EvalFrameClean true len maxFrame true).assertCrash)
    (fun len => !(h01EvalFrameReverted true len maxFrame true).assertCrash)
    attackMalformedPingLen rfl rfl

end Nghttp2CodeCert.BugInjection.Historical.H01
