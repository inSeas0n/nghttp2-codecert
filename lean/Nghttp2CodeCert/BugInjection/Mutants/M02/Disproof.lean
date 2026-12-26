import Nghttp2CodeCert.BugInjection.Mutants.M02.Witness

namespace Nghttp2CodeCert.BugInjection.Mutants.M02

open Nghttp2CodeCert.Spec

theorem buggy_not_safe :
    let r := m02AcceptClientStreamReverted lastSidWitness attackReplayedSid
    ¬ ClientStreamIdSafe lastSidWitness attackReplayedSid r.accepted := by
  dsimp only []
  intro hSafe
  have h := hSafe rfl
  exact (by decide : ¬ (5 < 3)) h.2.2.2

end Nghttp2CodeCert.BugInjection.Mutants.M02
