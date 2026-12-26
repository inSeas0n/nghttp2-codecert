import Nghttp2CodeCert.BugInjection.Historical.H05.Witness
import Nghttp2CodeCert.Proofs.StreamConservationProofs

namespace Nghttp2CodeCert.BugInjection.Historical.H05

open Nghttp2CodeCert.Spec
open ConstellationCore.BugCert

theorem clean_conserves_nonfatal :
    (h05TeardownClean attackLive attackFreed attackPend false).liveNext = 0 ∧
    (h05TeardownClean attackLive attackFreed attackPend false).pendNext = 0 :=
  ⟨rfl, rfl⟩

theorem clean_conserves_fatal_cb :
    (h05TeardownClean attackLive attackFreed attackPend true).liveNext = 0 ∧
    (h05TeardownClean attackLive attackFreed attackPend true).pendNext = 0 :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy :
    (fun fatal => decide ((h05TeardownClean attackLive attackFreed attackPend fatal).pendNext = 0)) ≠
    (fun fatal => decide ((h05TeardownReverted attackLive attackFreed attackPend fatal).pendNext = 0)) :=
  clean_ne_buggy_of_bool_witness
    (fun fatal => decide ((h05TeardownClean attackLive attackFreed attackPend fatal).pendNext = 0))
    (fun fatal => decide ((h05TeardownReverted attackLive attackFreed attackPend fatal).pendNext = 0))
    true rfl rfl

end Nghttp2CodeCert.BugInjection.Historical.H05
