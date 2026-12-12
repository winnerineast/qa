/-
Formal unbounded Lean 4 proofs of ReleaseManager core governance invariants.
Covers arbitrary stack sizes (beyond bounded finite-state BFS exploration) with zero sorry
and zero custom axioms.
-/

namespace RelmanPolicy

inductive TrustMode where
  | manual
  | supervised
  | auto
  deriving DecidableEq, Repr

inductive EnvTier where
  | dev
  | sit
  | uat
  | staging
  | prod
  deriving DecidableEq, Repr

structure StackItem where
  id : Nat
  verified : Bool
  deriving DecidableEq, Repr

structure MergeInput where
  andonActive : Bool
  hasConflict : Bool
  hasUnresolvedThread : Bool
  checksPassed : Bool
  author : String
  verifier : String
  env : EnvTier
  prodPolicyLock : Bool
  storedTrust : TrustMode
  deriving DecidableEq, Repr

def effectiveTrust (env : EnvTier) (prodPolicyLock : Bool) (stored : TrustMode) : TrustMode :=
  if prodPolicyLock && env == EnvTier.prod then
    match stored with
    | TrustMode.auto => TrustMode.supervised
    | other => other
  else
    stored

def allowMerge (m : MergeInput) : Bool :=
  !m.andonActive &&
  !m.hasConflict &&
  !m.hasUnresolvedThread &&
  m.checksPassed &&
  (m.author != m.verifier)

def allowAutoMerge (m : MergeInput) : Bool :=
  allowMerge m &&
  effectiveTrust m.env m.prodPolicyLock m.storedTrust == TrustMode.auto

def verifiedPrefix : List StackItem → List StackItem
  | [] => []
  | item :: rest =>
    if item.verified then item :: verifiedPrefix rest else []

theorem andon_halts_any_merge (m : MergeInput) (h : m.andonActive = true) :
    allowMerge m = false := by
  simp [allowMerge, h]

theorem no_author_self_merge (m : MergeInput) (h : m.author = m.verifier) :
    allowMerge m = false := by
  simp [allowMerge, h]

theorem prod_never_auto_merges (m : MergeInput)
    (henv : m.env = EnvTier.prod) (hlock : m.prodPolicyLock = true) :
    allowAutoMerge m = false := by
  cases htrust : m.storedTrust <;>
    simp [allowAutoMerge, effectiveTrust, henv, hlock, htrust]

theorem ceiling_prefix_all_verified :
    ∀ (stack : List StackItem) (x : StackItem),
      x ∈ verifiedPrefix stack → x.verified = true := by
  intro stack
  induction stack with
  | nil =>
    intro x hx
    simp [verifiedPrefix] at hx
  | cons head tail ih =>
    intro x hx
    simp only [verifiedPrefix] at hx
    split at hx
    case isTrue hhead =>
      cases List.mem_cons.mp hx with
      | inl heq => rw [heq]; exact hhead
      | inr htail => exact ih x htail
    case isFalse =>
      contradiction

end RelmanPolicy
