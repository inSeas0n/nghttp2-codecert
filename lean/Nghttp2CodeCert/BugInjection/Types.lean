namespace Nghttp2CodeCert.BugInjection

inductive Ng2BugCategory where
  | historicalCve
  | mutant
  deriving Repr, DecidableEq

structure Ng2BugCert where
  slotId : Nat
  bugId : String
  category : Ng2BugCategory
  advisoryId : String
  targetFile : String
  witnessToken : String
  deriving Repr, DecidableEq

end Nghttp2CodeCert.BugInjection
