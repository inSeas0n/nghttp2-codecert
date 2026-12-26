import Nghttp2CodeCert.BugInjection.Historical.H02.Witness

namespace Nghttp2CodeCert.BugInjection.Historical.H02

open Nghttp2CodeCert.Spec

/-- Directly refutes primary keep-alive forwarding prohibition `hSafe.1` (`fwdKeepAlive = false`). -/
theorem buggy_not_safe :
    let r := h02EvalUpgradeReverted true true false true attackCl
    ¬ UpgradeKeepAliveSafe true true false true r.fwdKeepAlive r.bodyDesync attackCl := by
  dsimp only []
  intro hSafe
  exact Bool.noConfusion (hSafe.1 rfl (Or.inr (Or.inl rfl)))

/-- Directly refutes Transfer-Encoding Upgrade forwarding prohibition `hSafe.1`. -/
theorem buggy_te_not_safe :
    let r := h02EvalUpgradeReverted true false true true 0
    ¬ UpgradeKeepAliveSafe true false true true r.fwdKeepAlive r.bodyDesync 0 := by
  dsimp only []
  intro hSafe
  exact Bool.noConfusion (hSafe.1 rfl (Or.inl rfl))

end Nghttp2CodeCert.BugInjection.Historical.H02
