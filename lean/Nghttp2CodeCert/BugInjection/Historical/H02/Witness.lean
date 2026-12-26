import Nghttp2CodeCert.Spec.SessionTermination
import Nghttp2CodeCert.BugInjection.Types

namespace Nghttp2CodeCert.BugInjection.Historical.H02

open Nghttp2CodeCert.Spec

def cert : Ng2BugCert :=
  { slotId := 2
    bugId := "H02"
    category := Ng2BugCategory.historicalCve
    advisoryId := "CVE-2026-58055"
    targetFile := "src/shrpx_https_upstream.cc"
    witnessToken := "WITNESS_H02_UPGRADE_CL_SMUGGLING" }

def benignCl : Nat := 32
def attackCl : Nat := 64

end Nghttp2CodeCert.BugInjection.Historical.H02
