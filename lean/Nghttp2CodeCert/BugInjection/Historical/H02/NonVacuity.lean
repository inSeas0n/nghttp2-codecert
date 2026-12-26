import Nghttp2CodeCert.BugInjection.Historical.H02.Witness
import Nghttp2CodeCert.Proofs.SessionTerminationProofs

namespace Nghttp2CodeCert.BugInjection.Historical.H02

open Nghttp2CodeCert.Spec
open ConstellationCore.BugCert

theorem clean_accepts_benign_get :
    (h02EvalUpgradeClean false true false true benignCl).rejected = false ∧
    (h02EvalUpgradeClean false true false true benignCl).fwdKeepAlive = true :=
  ⟨rfl, rfl⟩

theorem clean_rejects_upgrade_cl :
    (h02EvalUpgradeClean true true false true attackCl).rejected = true ∧
    (h02EvalUpgradeClean true true false true attackCl).bodyDesync = false :=
  ⟨rfl, rfl⟩

theorem clean_ne_buggy :
    (fun cl => !(h02EvalUpgradeClean true true false true cl).bodyDesync) ≠
    (fun cl => !(h02EvalUpgradeReverted true true false true cl).bodyDesync) :=
  clean_ne_buggy_of_bool_witness
    (fun cl => !(h02EvalUpgradeClean true true false true cl).bodyDesync)
    (fun cl => !(h02EvalUpgradeReverted true true false true cl).bodyDesync)
    attackCl rfl rfl

end Nghttp2CodeCert.BugInjection.Historical.H02
