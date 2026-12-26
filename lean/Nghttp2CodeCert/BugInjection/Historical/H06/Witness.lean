import Nghttp2CodeCert.Spec.FrameDoSBudgets
import Nghttp2CodeCert.BugInjection.Types

namespace Nghttp2CodeCert.BugInjection.Historical.H06

open Nghttp2CodeCert.Spec

def cert : Ng2BugCert :=
  { slotId := 6
    bugId := "H06"
    category := Ng2BugCategory.historicalCve
    advisoryId := "CVE-2020-11080"
    targetFile := "lib/nghttp2_session.c"
    witnessToken := "WITNESS_H06_SETTINGS_FLOOD_OVERFLOW" }

def maxSettingsWitness : Nat := NGHTTP2_DEFAULT_MAX_SETTINGS
def benignPayloadBytes : Nat := 6 * 4
def attackPayloadBytes : Nat := 6 * 2048

end Nghttp2CodeCert.BugInjection.Historical.H06
