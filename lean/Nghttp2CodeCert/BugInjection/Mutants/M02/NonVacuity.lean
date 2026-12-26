import Nghttp2CodeCert.BugInjection.Mutants.M02.Witness
import Nghttp2CodeCert.Proofs.FlowControlAndIdsProofs

namespace Nghttp2CodeCert.BugInjection.Mutants.M02

open Nghttp2CodeCert.Spec
open ConstellationCore.BugCert

theorem clean_accepts_monotonic_odd :
    (m02AcceptClientStreamClean lastSidWitness benignNextSid).accepted = true ∧
    (m02AcceptClientStreamClean lastSidWitness benignNextSid).lastSidNext = 7 :=
  ⟨rfl, rfl⟩

theorem clean_rejects_replayed_lower_odd :
    (m02AcceptClientStreamClean lastSidWitness attackReplayedSid).accepted = false ∧
    (m02AcceptClientStreamClean lastSidWitness attackReplayedSid).protoError = true :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy :
    (fun sid => !(m02AcceptClientStreamClean lastSidWitness sid).accepted) ≠
    (fun sid => !(m02AcceptClientStreamReverted lastSidWitness sid).accepted) :=
  clean_ne_buggy_of_bool_witness
    (fun sid => !(m02AcceptClientStreamClean lastSidWitness sid).accepted)
    (fun sid => !(m02AcceptClientStreamReverted lastSidWitness sid).accepted)
    attackReplayedSid rfl rfl

end Nghttp2CodeCert.BugInjection.Mutants.M02
