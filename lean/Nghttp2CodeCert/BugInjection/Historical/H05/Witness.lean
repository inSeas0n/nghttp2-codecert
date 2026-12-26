import Nghttp2CodeCert.Spec.StreamConservation
import Nghttp2CodeCert.BugInjection.Types

namespace Nghttp2CodeCert.BugInjection.Historical.H05

open Nghttp2CodeCert.Spec

def cert : Ng2BugCert :=
  { slotId := 5
    bugId := "H05"
    category := Ng2BugCategory.historicalCve
    advisoryId := "CVE-2023-35945"
    targetFile := "lib/nghttp2_session.c"
    witnessToken := "WITNESS_H05_GOAWAY_STREAM_LEAK" }

def attackCreated : Nat := 1
def attackLive : Nat := 1
def attackFreed : Nat := 0
def attackPend : Nat := 1

end Nghttp2CodeCert.BugInjection.Historical.H05
