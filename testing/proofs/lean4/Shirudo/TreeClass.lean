-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Shirudo.TreeSpec

/-!
The union of upatch trees decided on the classes of nodes. For one
upatch name `union_by_classes()` of tools/shirudo-build/tree-merge.c
cuts the nodes into the classes the name's selectors tell apart
(`tree_classes_init()` of tools/shirudo-build/tree-classes.c), the
classes `reps` of `Shirudo.TreeSpec` has a node of, and decides each
test on them. `dropB` follows `union_classes_drop_idle()`, which leaves
out a delete that finds nothing to unload on any class it reaches,
`partsFromB` follows `union_classes_parts()`, `heldB` follows
`union_classes_take()`, and `unionBlocksB` and `unionOfNameB` follow
the loop of `union_by_classes()`. A part no class shares with a part
taken is taken beside it, a part that reaches the classes of the first
part taken that shares one with it and leaves each the same is taken
once, and any other part is refused.

Each test on the classes is the test on every node (`apartB_iff`,
`sameB_iff`, `holds_dropB`), so a node holds of the union what the
sources give it (`holds_unionOfNameB`), and the union of a name is
refused only for two parts of which neither reaches the nodes of the
other alone and leaves them the same, and that share a node
(`unionOfNameB_defined`). `unionOfNameBy` takes a name by its classes
or by `unionOfName` of `Shirudo.TreeUnion`, as `union_of_name()` takes
it by its selectors where they tell more than `TREE_CLASSES_MAX`
classes apart, and `Tree.unionBy` realizes the union whichever way each
name is taken (`unionBy_realizes`). The model counts neither classes nor
comparisons: the C takes by selectors a name of more classes than
`TREE_CLASSES_MAX`, and refuses a union whose work passes
`TREE_UNION_MAX_WORK`.
-/

namespace Shirudo.TreeClass

open Shirudo.TreeUnion
open Shirudo.TreeSpec
open Shirudo.TreeOverlap hiding Op ends

/-! ### Tests on every node and on a node of each class -/

/-- An operation of `p` reaches the node. -/
def meets (n : Node) (id : Str) (p : List Op) : Bool := p.any (reaches n id)

/-- No node is reached by an operation of `p` and one of `q`. -/
def ApartOn (id : Str) (p q : List Op) : Prop :=
  ∀ n, (meets n id p && meets n id q) = false

/-- `p` and `q` reach the same nodes and leave each the same. -/
def SameOn (id : Str) (p q : List Op) : Prop :=
  ∀ n, meets n id p = meets n id q ∧ holds n id p = holds n id q

/-- `ApartOn` on the nodes of `R`. -/
def apartB (R : List Node) (id : Str) (p q : List Op) : Bool :=
  R.all fun r => !(meets r id p && meets r id q)

/-- `SameOn` on the nodes of `R`. -/
def sameB (R : List Node) (id : Str) (p q : List Op) : Bool :=
  R.all fun r => meets r id p == meets r id q && holds r id p == holds r id q

theorem last_none_meets (n : Node) (id : Str) (p : List Op) :
    last n id p = none ↔ meets n id p = false := by
  rw [last_none_iff]
  simp [meets]

theorem meets_of_last (n : Node) (id : Str) (p : List Op) (o : Op)
    (h : last n id p = some o) : meets n id p = true := by
  cases hm : meets n id p
  · rw [(last_none_meets n id p).2 hm] at h
    cases h
  · rfl

theorem reaches_proj (σ : List Selector) (n : Node) (id : Str) (o : Op)
    (h : o.selector ∈ σ) : reaches (proj σ n) id o = reaches n id o := by
  unfold reaches
  rw [proj_matches σ n o.selector h]

theorem meets_proj (σ : List Selector) (n : Node) (id : Str) (p : List Op)
    (h : ∀ o, o ∈ p → o.selector ∈ σ) : meets (proj σ n) id p = meets n id p :=
  any_congr' _ _ _ fun o ho => reaches_proj σ n id o (h o ho)

theorem holds_proj (σ : List Selector) (n : Node) (id : Str) (p : List Op)
    (h : ∀ o, o ∈ p → o.selector ∈ σ) : holds (proj σ n) id p = holds n id p := by
  unfold holds
  rw [last_congr n (proj σ n) id p fun o ho => proj_matches σ n o.selector (h o ho)]

theorem apartB_iff (σ : List Selector) (id : Str) (p q : List Op)
    (hp : ∀ o, o ∈ p → o.selector ∈ σ) (hq : ∀ o, o ∈ q → o.selector ∈ σ) :
    apartB (reps σ) id p q = true ↔ ApartOn id p q := by
  unfold apartB ApartOn
  simp only [List.all_eq_true, Bool.not_eq_true']
  constructor
  · intro h n
    have := h _ (proj_mem σ n)
    rwa [meets_proj σ n id p hp, meets_proj σ n id q hq] at this
  · exact fun h r _ => h r

theorem sameB_iff (σ : List Selector) (id : Str) (p q : List Op)
    (hp : ∀ o, o ∈ p → o.selector ∈ σ) (hq : ∀ o, o ∈ q → o.selector ∈ σ) :
    sameB (reps σ) id p q = true ↔ SameOn id p q := by
  unfold sameB SameOn
  simp only [List.all_eq_true, Bool.and_eq_true, beq_iff_eq]
  constructor
  · intro h n
    have := h _ (proj_mem σ n)
    rwa [meets_proj σ n id p hp, meets_proj σ n id q hq,
      holds_proj σ n id p hp, holds_proj σ n id q hq] at this
  · exact fun h r _ => h r

theorem sameB_refl (R : List Node) (id : Str) (p : List Op) :
    sameB R id p p = true := by
  simp [sameB]

theorem sameB_symm (R : List Node) (id : Str) (p q : List Op)
    (h : sameB R id p q = true) : sameB R id q p = true := by
  simp only [sameB, List.all_eq_true, Bool.and_eq_true, beq_iff_eq] at h ⊢
  exact fun r hr => ⟨(h r hr).1.symm, (h r hr).2.symm⟩

theorem sameB_trans (R : List Node) (id : Str) (p q x : List Op)
    (h1 : sameB R id p q = true) (h2 : sameB R id q x = true) :
    sameB R id p x = true := by
  simp only [sameB, List.all_eq_true, Bool.and_eq_true, beq_iff_eq] at h1 h2 ⊢
  exact fun r hr => ⟨(h1 r hr).1.trans (h2 r hr).1, (h1 r hr).2.trans (h2 r hr).2⟩

theorem apartB_symm (R : List Node) (id : Str) (p q : List Op)
    (h : apartB R id p q = true) : apartB R id q p = true := by
  simp only [apartB, List.all_eq_true] at h ⊢
  intro r hr
  rw [Bool.and_comm]
  exact h r hr

/-- Parts that reach the nodes of two parts no node shares share none. -/
theorem apartB_of_sameB (R : List Node) (id : Str) (k k' x y : List Op)
    (hx : sameB R id k x = true) (hy : sameB R id k' y = true)
    (h : apartB R id k k' = true) : apartB R id x y = true := by
  simp only [sameB, List.all_eq_true, Bool.and_eq_true, beq_iff_eq] at hx hy
  simp only [apartB, List.all_eq_true] at h ⊢
  intro r hr
  rw [← (hx r hr).1, ← (hy r hr).1]
  exact h r hr

/-! ### The classes of a name -/

/-- The selectors of the operations of one name in the sources. -/
def nameSelectors (id : Str) (ss : List Tree) : List Selector :=
  (ss.flatMap fun s => block id s.ops).map (·.selector)

/-- A node of each class the selectors of a name tell apart. -/
def nameReps (id : Str) (ss : List Tree) : List Node := reps (nameSelectors id ss)

theorem mem_nameSelectors (id : Str) (ss : List Tree) (s : Tree) (o : Op)
    (hs : s ∈ ss) (ho : o ∈ block id s.ops) : o.selector ∈ nameSelectors id ss :=
  List.mem_map.2 ⟨o, List.mem_flatMap.2 ⟨s, hs, ho⟩, rfl⟩

/-! ### A delete that unloads nothing on any class -/

/-- `union_classes_drop_idle()`: the operations of a block without a
delete that finds nothing to unload on any node of `R` it reaches, after
the operations kept before it, which are `kept`. -/
def dropB (R : List Node) (id : Str) (kept : List Op) : List Op → List Op
  | [] => kept
  | op :: rest =>
    if op.delete && R.all (fun r => !reaches r id op || holds r id kept == none)
    then dropB R id kept rest
    else dropB R id (kept ++ [op]) rest

theorem dropB_subset (R : List Node) (id : Str) (kept ops : List Op) (o : Op)
    (h : o ∈ dropB R id kept ops) : o ∈ kept ∨ o ∈ ops := by
  induction ops generalizing kept with
  | nil => exact Or.inl h
  | cons op rest ih =>
    simp only [dropB] at h
    split at h
    · rcases ih kept h with h | h
      · exact Or.inl h
      · exact Or.inr (List.mem_cons_of_mem _ h)
    · rcases ih _ h with h | h
      · rcases List.mem_append.1 h with h | h
        · exact Or.inl h
        · rw [List.mem_singleton.1 h]
          exact Or.inr List.mem_cons_self
      · exact Or.inr (List.mem_cons_of_mem _ h)

/-- A delete that reaches a node only where it holds nothing changes
nothing the node holds. -/
theorem holds_skip (n : Node) (id : Str) (kept rest : List Op) (d : Op)
    (hd : d.delete = true) (h : reaches n id d = true → holds n id kept = none) :
    holds n id (kept ++ d :: rest) = holds n id (kept ++ rest) := by
  rw [holds_eq_foldl, holds_eq_foldl, List.foldl_append, List.foldl_append,
    List.foldl_cons]
  congr 1
  rw [← holds_eq_foldl]
  unfold step
  split
  · rename_i hr
    rw [h hr]
    simp [says, hd]
  · rfl

theorem holds_dropB (σ : List Selector) (n : Node) (id : Str) (kept ops : List Op)
    (hk : ∀ o, o ∈ kept → o.selector ∈ σ) (ho : ∀ o, o ∈ ops → o.selector ∈ σ) :
    holds n id (dropB (reps σ) id kept ops) = holds n id (kept ++ ops) := by
  induction ops generalizing kept with
  | nil => simp [dropB]
  | cons op rest ih =>
    have hr : ∀ o, o ∈ rest → o.selector ∈ σ := fun o h =>
      ho o (List.mem_cons_of_mem _ h)
    simp only [dropB]
    split
    · rename_i hc
      simp only [Bool.and_eq_true, List.all_eq_true, Bool.or_eq_true,
        Bool.not_eq_true', beq_iff_eq] at hc
      rw [ih kept hk hr, holds_skip n id kept rest op hc.1]
      intro hreach
      have := hc.2 _ (proj_mem σ n)
      rw [reaches_proj σ n id op (ho op List.mem_cons_self), holds_proj σ n id kept hk,
        hreach] at this
      simpa using this
    · rw [ih (kept ++ [op]) (fun o h => by
          rcases List.mem_append.1 h with h | h
          · exact hk o h
          · rw [List.mem_singleton.1 h]
            exact ho op List.mem_cons_self) hr]
      simp

/-! ### The parts of a block -/

/-- `union_classes_parts()`: the operations from `cur` on, cut after each
operation where no node of `R` is reached by one up to it and one after
it. -/
def partsFromB (R : List Node) (id : Str) (cur : List Op) : List Op → List (List Op)
  | [] => if cur.isEmpty then [] else [cur]
  | op :: rest =>
    if apartB R id (cur ++ [op]) rest then (cur ++ [op]) :: partsFromB R id [] rest
    else partsFromB R id (cur ++ [op]) rest

/-- The parts of a block, cut on the nodes of `R`. -/
def partsB (R : List Node) (id : Str) (b : List Op) : List (List Op) :=
  partsFromB R id [] b

theorem flatten_partsFromB (R : List Node) (id : Str) (cur xs : List Op) :
    (partsFromB R id cur xs).flatten = cur ++ xs := by
  induction xs generalizing cur with
  | nil =>
    simp only [partsFromB]
    split
    · rename_i h
      simp [List.isEmpty_iff.1 h]
    · simp
  | cons op rest ih =>
    simp only [partsFromB]
    split
    · simp [ih]
    · simp [ih]

theorem flatten_partsB (R : List Node) (id : Str) (b : List Op) :
    (partsB R id b).flatten = b := by
  simp [partsB, flatten_partsFromB]

theorem mem_of_mem_partsB (R : List Node) (id : Str) (b p : List Op) (o : Op)
    (hp : p ∈ partsB R id b) (ho : o ∈ p) : o ∈ b := by
  have : o ∈ (partsB R id b).flatten := List.mem_flatten.2 ⟨p, hp, ho⟩
  rwa [flatten_partsB] at this

theorem apartOn_subset (id : Str) (a b b' : List Op) (h : ApartOn id a b)
    (hb : ∀ y, y ∈ b' → y ∈ b) : ApartOn id a b' := by
  intro n
  cases ha : meets n id a
  · rfl
  · have := h n
    rw [ha, Bool.true_and] at this
    simp only [Bool.true_and]
    simp only [meets, List.any_eq_false] at this ⊢
    exact fun y hy => this y (hb y hy)

theorem pairwise_partsFromB (σ : List Selector) (id : Str) (cur xs : List Op)
    (h : ∀ o, o ∈ cur ++ xs → o.selector ∈ σ) :
    (partsFromB (reps σ) id cur xs).Pairwise (ApartOn id) := by
  induction xs generalizing cur with
  | nil =>
    simp only [partsFromB]
    split
    · exact List.Pairwise.nil
    · exact List.pairwise_singleton _ _
  | cons op rest ih =>
    simp only [partsFromB]
    split
    · rename_i ha
      have hcur : ∀ o, o ∈ cur ++ [op] → o.selector ∈ σ := fun o ho =>
        h o (by simp only [List.mem_append, List.mem_singleton] at ho ⊢
                rcases ho with ho | ho
                · exact Or.inl ho
                · exact Or.inr (ho ▸ List.mem_cons_self))
      have hrest : ∀ o, o ∈ rest → o.selector ∈ σ := fun o ho =>
        h o (List.mem_append_right _ (List.mem_cons_of_mem _ ho))
      have hap := (apartB_iff σ id _ _ hcur hrest).1 ha
      refine List.pairwise_cons.2 ⟨fun q hq => apartOn_subset id _ _ _ hap
        fun y hy => ?_, ih [] (by simpa using hrest)⟩
      have : y ∈ (partsFromB (reps σ) id [] rest).flatten :=
        List.mem_flatten.2 ⟨q, hq, hy⟩
      simpa [flatten_partsFromB] using this
    · exact ih _ (by simpa using h)

/-- The one part of parts no node shares that reaches a node decides
what the node holds of all of them. -/
theorem last_flatten_apart (n : Node) (id : Str) (bs : List (List Op))
    (k : List Op) (o : Op) (hp : bs.Pairwise (ApartOn id)) (hk : k ∈ bs)
    (h : last n id k = some o) : last n id bs.flatten = some o := by
  induction bs with
  | nil => cases hk
  | cons b rest ih =>
    rw [List.pairwise_cons] at hp
    rw [List.flatten_cons]
    rcases List.mem_cons.1 hk with rfl | hk
    · have hnone : last n id rest.flatten = none := by
        rw [last_none_iff]
        intro x hx
        obtain ⟨q, hq, hxq⟩ := List.mem_flatten.1 hx
        have := hp.1 q hq n
        rw [meets_of_last n id k o h, Bool.true_and] at this
        simp only [meets, List.any_eq_false] at this
        simpa using this x hxq
      rw [last_append_none n id k _ hnone]
      exact h
    · exact last_append_some n id b _ o (ih hp.2 hk)

/-! ### The union of the sources for one upatch name -/

/-- `union_classes_take()`: part `b` against the parts taken so far.
`some false` when no node of `R` is reached by it and one of them, `some
true` when the first that shares one with it reaches the same nodes of
`R` and leaves each the same, `none` otherwise. -/
def heldB (R : List Node) (id : Str) (b : List Op) : List (List Op) → Option Bool
  | [] => some false
  | k :: rest =>
    if apartB R id k b then heldB R id b rest
    else if sameB R id k b then some true
    else none

theorem heldB_false (R : List Node) (id : Str) (b : List Op) (kept : List (List Op))
    (h : heldB R id b kept = some false) : ∀ k, k ∈ kept → apartB R id k b = true := by
  induction kept with
  | nil => intro k hk; cases hk
  | cons k rest ih =>
    simp only [heldB] at h
    split at h
    · rename_i ha
      intro x hx
      rcases List.mem_cons.1 hx with rfl | hx
      · exact ha
      · exact ih h x hx
    · split at h <;> cases h

theorem heldB_true (R : List Node) (id : Str) (b : List Op) (kept : List (List Op))
    (h : heldB R id b kept = some true) : ∃ k, k ∈ kept ∧ sameB R id k b = true := by
  induction kept with
  | nil => simp [heldB] at h
  | cons k rest ih =>
    simp only [heldB] at h
    split at h
    · obtain ⟨x, hx, hs⟩ := ih h
      exact ⟨x, List.mem_cons_of_mem _ hx, hs⟩
    · split at h
      · rename_i hs
        exact ⟨k, List.mem_cons_self, hs⟩
      · cases h

theorem heldB_none (R : List Node) (id : Str) (b : List Op) (kept : List (List Op))
    (h : heldB R id b kept = none) :
    ∃ k, k ∈ kept ∧ apartB R id k b = false ∧ sameB R id k b = false := by
  induction kept with
  | nil => simp [heldB] at h
  | cons k rest ih =>
    simp only [heldB] at h
    split at h
    · obtain ⟨x, hx, ha, hs⟩ := ih h
      exact ⟨x, List.mem_cons_of_mem _ hx, ha, hs⟩
    · rename_i ha
      split at h
      · cases h
      · rename_i hs
        exact ⟨k, List.mem_cons_self, by simpa using ha, by simpa using hs⟩

/-- The loop of `union_by_classes()`: each part in the order of the
sources, taken unless a part taken before reaches the same nodes and
leaves each the same. -/
def unionBlocksB (R : List Node) (id : Str) (kept : List (List Op)) :
    List (List Op) → Option (List (List Op))
  | [] => some kept
  | b :: rest =>
    match heldB R id b kept with
    | none => none
    | some true => unionBlocksB R id kept rest
    | some false => unionBlocksB R id (kept ++ [b]) rest

theorem pairwise_snoc {α : Type} (P : α → α → Prop) (l : List α) (b : α)
    (hl : l.Pairwise P) (hb : ∀ k, k ∈ l → P k b) : (l ++ [b]).Pairwise P := by
  rw [List.pairwise_append]
  exact ⟨hl, List.pairwise_singleton _ _, fun k hk y hy => by
    rw [List.mem_singleton.1 hy]
    exact hb k hk⟩

theorem unionBlocksB_some (R : List Node) (id : Str) (kept bs out : List (List Op))
    (h : unionBlocksB R id kept bs = some out)
    (hk : kept.Pairwise fun x y => apartB R id x y = true) :
    (out.Pairwise fun x y => apartB R id x y = true) ∧
      (∀ x, x ∈ out → x ∈ kept ∨ x ∈ bs) ∧
      (∀ x, x ∈ kept → x ∈ out) ∧
      (∀ x, x ∈ bs → ∃ k, k ∈ out ∧ sameB R id k x = true) := by
  induction bs generalizing kept with
  | nil =>
    simp only [unionBlocksB, Option.some.injEq] at h
    subst h
    exact ⟨hk, fun x hx => Or.inl hx, fun x hx => hx, fun x hx => by cases hx⟩
  | cons b rest ih =>
    simp only [unionBlocksB] at h
    cases hh : heldB R id b kept with
    | none => simp [hh] at h
    | some twice =>
      cases twice with
      | true =>
        simp only [hh] at h
        obtain ⟨hp, hin, hkept, hsame⟩ := ih kept h hk
        refine ⟨hp, fun x hx => ?_, hkept, fun x hx => ?_⟩
        · rcases hin x hx with hx | hx
          · exact Or.inl hx
          · exact Or.inr (List.mem_cons_of_mem _ hx)
        · rcases List.mem_cons.1 hx with rfl | hx
          · obtain ⟨k, hkm, hs⟩ := heldB_true R id x kept hh
            exact ⟨k, hkept k hkm, hs⟩
          · exact hsame x hx
      | false =>
        simp only [hh] at h
        obtain ⟨hp, hin, hkept, hsame⟩ :=
          ih (kept ++ [b]) h (pairwise_snoc _ kept b hk (heldB_false R id b kept hh))
        refine ⟨hp, fun x hx => ?_, fun x hx => hkept x (List.mem_append_left _ hx),
          fun x hx => ?_⟩
        · rcases hin x hx with hx | hx
          · rcases List.mem_append.1 hx with hx | hx
            · exact Or.inl hx
            · exact Or.inr (List.mem_singleton.1 hx ▸ List.mem_cons_self)
          · exact Or.inr (List.mem_cons_of_mem _ hx)
        · rcases List.mem_cons.1 hx with rfl | hx
          · exact ⟨x, hkept x (by simp), sameB_refl R id x⟩
          · exact hsame x hx

theorem unionBlocksB_none (R : List Node) (id : Str) (kept bs : List (List Op))
    (h : unionBlocksB R id kept bs = none) :
    ∃ x, x ∈ kept ++ bs ∧ ∃ y, y ∈ kept ++ bs ∧
      apartB R id x y = false ∧ sameB R id x y = false := by
  induction bs generalizing kept with
  | nil => simp [unionBlocksB] at h
  | cons b rest ih =>
    simp only [unionBlocksB] at h
    cases hh : heldB R id b kept with
    | none =>
      obtain ⟨k, hk, ha, hs⟩ := heldB_none R id b kept hh
      exact ⟨k, List.mem_append_left _ hk, b, by simp, ha, hs⟩
    | some twice =>
      have sub : ∀ x, x ∈ kept ++ rest → x ∈ kept ++ b :: rest := fun x hx => by
        rcases List.mem_append.1 hx with hx | hx
        · exact List.mem_append_left _ hx
        · exact List.mem_append_right _ (List.mem_cons_of_mem _ hx)
      cases twice with
      | true =>
        simp only [hh] at h
        obtain ⟨x, hx, y, hy, ha, hs⟩ := ih kept h
        exact ⟨x, sub x hx, y, sub y hy, ha, hs⟩
      | false =>
        simp only [hh] at h
        obtain ⟨x, hx, y, hy, ha, hs⟩ := ih (kept ++ [b]) h
        rw [List.append_assoc, List.singleton_append] at hx hy
        exact ⟨x, hx, y, hy, ha, hs⟩

theorem pairwise_ne {α : Type} (P : α → α → Prop) (l : List α) (hp : l.Pairwise P)
    (x y : α) (hx : x ∈ l) (hy : y ∈ l) (hne : x ≠ y) : P x y ∨ P y x := by
  induction l with
  | nil => cases hx
  | cons a rest ih =>
    rw [List.pairwise_cons] at hp
    rcases List.mem_cons.1 hx with rfl | hx'
    · rcases List.mem_cons.1 hy with rfl | hy'
      · exact absurd rfl hne
      · exact Or.inl (hp.1 y hy')
    · rcases List.mem_cons.1 hy with rfl | hy'
      · exact Or.inr (hp.1 x hx')
      · exact ih hp.2 hx' hy'

/-- The parts of the sources have a union on the classes exactly when
any two of them share no node of `R` or reach the same nodes of `R` and
leave each the same. -/
theorem unionBlocksB_defined (R : List Node) (id : Str) (bs : List (List Op)) :
    (∃ out, unionBlocksB R id [] bs = some out) ↔
      ∀ x, x ∈ bs → ∀ y, y ∈ bs → apartB R id x y = true ∨ sameB R id x y = true := by
  constructor
  · rintro ⟨out, h⟩ x hx y hy
    obtain ⟨hp, _, _, hsame⟩ := unionBlocksB_some R id [] bs out h List.Pairwise.nil
    obtain ⟨kx, hkx, hsx⟩ := hsame x hx
    obtain ⟨ky, hky, hsy⟩ := hsame y hy
    by_cases he : kx = ky
    · subst he
      exact Or.inr (sameB_trans R id x kx y (sameB_symm R id kx x hsx) hsy)
    · refine Or.inl (apartB_of_sameB R id kx ky x y hsx hsy ?_)
      rcases pairwise_ne _ out hp kx ky hkx hky he with h | h
      · exact h
      · exact apartB_symm R id ky kx h
  · intro hc
    cases h : unionBlocksB R id [] bs with
    | some out => exact ⟨out, rfl⟩
    | none =>
      obtain ⟨x, hx, y, hy, ha, hs⟩ := unionBlocksB_none R id [] bs h
      rcases hc x (by simpa using hx) y (by simpa using hy) with h' | h'
      · rw [ha] at h'
        cases h'
      · rw [hs] at h'
        cases h'

/-- The parts the sources hold of one name, decided on the nodes `R`. -/
def unitsB (R : List Node) (id : Str) (ss : List Tree) : List (List Op) :=
  ss.flatMap fun s => partsB R id (dropB R id [] (block id s.ops))

/-- `union_by_classes()`: what a merged tree holds of one upatch name,
decided on the classes of the name's selectors, or nothing, a
refusal. -/
def unionOfNameB (id : Str) (ss : List Tree) : Option (List Op) :=
  (unionBlocksB (nameReps id ss) id [] (unitsB (nameReps id ss) id ss)).map
    List.flatten

theorem mem_unitsB (R : List Node) (id : Str) (ss : List Tree) (p : List Op) :
    p ∈ unitsB R id ss ↔
      ∃ s, s ∈ ss ∧ p ∈ partsB R id (dropB R id [] (block id s.ops)) := by
  simp [unitsB]

/-- An operation of a unit is of a source's block. -/
theorem unitsB_ops (R : List Node) (id : Str) (ss : List Tree) (p : List Op) (o : Op)
    (hp : p ∈ unitsB R id ss) (ho : o ∈ p) : ∃ s, s ∈ ss ∧ o ∈ block id s.ops := by
  obtain ⟨s, hs, hps⟩ := (mem_unitsB R id ss p).1 hp
  have := mem_of_mem_partsB R id _ p o hps ho
  rcases dropB_subset R id [] _ o this with h | h
  · cases h
  · exact ⟨s, hs, h⟩

theorem unitsB_selectors (id : Str) (ss : List Tree) (p : List Op)
    (hp : p ∈ unitsB (nameReps id ss) id ss) :
    ∀ o, o ∈ p → o.selector ∈ nameSelectors id ss := fun o ho => by
  obtain ⟨s, hs, hob⟩ := unitsB_ops _ id ss p o hp ho
  exact mem_nameSelectors id ss s o hs hob

/-- What a source loads of a name is what the parts of its block load,
without the deletes `dropB` leaves out. -/
theorem on_partsB (id : Str) (ss : List Tree) (s : Tree) (hs : s ∈ ss) (n : Node) :
    s.on n id = holds n id (partsB (nameReps id ss) id
      (dropB (nameReps id ss) id [] (block id s.ops))).flatten := by
  rw [flatten_partsB, nameReps, holds_dropB _ n id [] _ (fun o h => by cases h)
    (fun o ho => mem_nameSelectors id ss s o hs ho)]
  simp [Tree.on, holds, last_block]

theorem pairwise_partsB (id : Str) (ss : List Tree) (s : Tree) (hs : s ∈ ss) :
    (partsB (nameReps id ss) id
      (dropB (nameReps id ss) id [] (block id s.ops))).Pairwise (ApartOn id) :=
  pairwise_partsFromB _ id [] _ fun o ho => by
    simp only [List.nil_append] at ho
    rcases dropB_subset _ id [] _ o ho with h | h
    · cases h
    · exact mem_nameSelectors id ss s o hs h

/-- A node holds of the union of a name decided on its classes what a
source gives it. -/
theorem holds_unionOfNameB (id : Str) (ss : List Tree) (u : List Op) (n : Node)
    (p : Str) (h : unionOfNameB id ss = some u) :
    holds n id u = some p ↔ ∃ s, s ∈ ss ∧ s.on n id = some p := by
  unfold unionOfNameB at h
  cases hb : unionBlocksB (nameReps id ss) id [] (unitsB (nameReps id ss) id ss) with
  | none => simp [hb] at h
  | some out =>
    simp only [hb, Option.map_some, Option.some.injEq] at h
    subst h
    obtain ⟨hpb, hin, _, hsame⟩ :=
      unionBlocksB_some _ id [] _ out hb List.Pairwise.nil
    have hunit : ∀ x, x ∈ out → x ∈ unitsB (nameReps id ss) id ss := fun x hx => by
      simpa using hin x hx
    have hpo : out.Pairwise (ApartOn id) :=
      List.Pairwise.imp_of_mem (fun {x y} hx hy hxy =>
        (apartB_iff _ id x y (unitsB_selectors id ss x (hunit x hx))
          (unitsB_selectors id ss y (hunit y hy))).1 hxy) hpb
    constructor
    · intro hp
      unfold holds at hp
      cases hl : last n id out.flatten with
      | none => rw [hl] at hp; cases hp
      | some o =>
        obtain ⟨k, hk, hlk⟩ := last_flatten n id out o hl
        obtain ⟨s, hs, hks⟩ := (mem_unitsB _ id ss k).1 (hunit k hk)
        refine ⟨s, hs, ?_⟩
        rw [on_partsB id ss s hs n, holds,
          last_flatten_apart n id _ k o (pairwise_partsB id ss s hs) hks hlk, ← hl]
        exact hp
    · rintro ⟨s, hs, hp⟩
      rw [on_partsB id ss s hs n, holds] at hp
      cases hl : last n id (partsB (nameReps id ss) id
          (dropB (nameReps id ss) id [] (block id s.ops))).flatten with
      | none => rw [hl] at hp; cases hp
      | some o =>
        rw [hl] at hp
        obtain ⟨q, hq, hlq⟩ := last_flatten n id _ o hl
        have hqu : q ∈ unitsB (nameReps id ss) id ss :=
          (mem_unitsB _ id ss q).2 ⟨s, hs, hq⟩
        obtain ⟨k, hk, hsk⟩ := hsame q hqu
        have hkq := ((sameB_iff _ id k q (unitsB_selectors id ss k (hunit k hk))
          (unitsB_selectors id ss q hqu)).1 hsk) n
        have hmk : meets n id k = true := by
          rw [hkq.1]
          exact meets_of_last n id q o hlq
        cases hlk : last n id k with
        | none => rw [(last_none_meets n id k).1 hlk] at hmk; cases hmk
        | some o' =>
          have hko : holds n id k = some p := by
            rw [hkq.2, holds, hlq]
            exact hp
          unfold holds
          rw [last_flatten_apart n id out k o' hpo hk hlk, ← hlk]
          exact hko

/-- Defined exactly when: the union of a name decided on its classes is
refused only for two parts that share a node and differ on one. -/
theorem unionOfNameB_defined (id : Str) (ss : List Tree) :
    (∃ u, unionOfNameB id ss = some u) ↔
      ∀ x, x ∈ unitsB (nameReps id ss) id ss → ∀ y, y ∈ unitsB (nameReps id ss) id ss →
        ApartOn id x y ∨ SameOn id x y := by
  have hdef : (∃ u, unionOfNameB id ss = some u) ↔
      ∃ out, unionBlocksB (nameReps id ss) id [] (unitsB (nameReps id ss) id ss) =
        some out := by
    unfold unionOfNameB
    cases unionBlocksB (nameReps id ss) id [] (unitsB (nameReps id ss) id ss) <;> simp
  rw [hdef, unionBlocksB_defined]
  constructor
  · intro h x hx y hy
    have hsx := unitsB_selectors id ss x hx
    have hsy := unitsB_selectors id ss y hy
    rcases h x hx y hy with h | h
    · exact Or.inl ((apartB_iff _ id x y hsx hsy).1 h)
    · exact Or.inr ((sameB_iff _ id x y hsx hsy).1 h)
  · intro h x hx y hy
    have hsx := unitsB_selectors id ss x hx
    have hsy := unitsB_selectors id ss y hy
    rcases h x hx y hy with h | h
    · exact Or.inl ((apartB_iff _ id x y hsx hsy).2 h)
    · exact Or.inr ((sameB_iff _ id x y hsx hsy).2 h)

theorem unionOfNameB_id (id : Str) (ss : List Tree) (u : List Op) (o : Op)
    (h : unionOfNameB id ss = some u) (ho : o ∈ u) : o.id = id := by
  unfold unionOfNameB at h
  cases hb : unionBlocksB (nameReps id ss) id [] (unitsB (nameReps id ss) id ss) with
  | none => simp [hb] at h
  | some out =>
    simp only [hb, Option.map_some, Option.some.injEq] at h
    subst h
    obtain ⟨_, hin, _, _⟩ := unionBlocksB_some _ id [] _ out hb List.Pairwise.nil
    obtain ⟨k, hk, hok⟩ := List.mem_flatten.1 ho
    obtain ⟨s, _, hob⟩ := unitsB_ops _ id ss k o (by simpa using hin k hk) hok
    simpa [block] using (List.mem_filter.1 hob).2

/-! ### Each name by its classes or by its selectors -/

/-- `union_of_name()`: a name by its classes where `byClass` says so,
by `unionOfName` otherwise, as the C does past `TREE_CLASSES_MAX`
classes. -/
def unionOfNameBy (byClass : Str → Bool) (id : Str) (ss : List Tree) :
    Option (List Op) :=
  if byClass id then unionOfNameB id ss else unionOfName id ss

theorem holds_unionOfName (id : Str) (ss : List Tree) (u : List Op) (n : Node)
    (p : Str) (h : unionOfName id ss = some u) :
    holds n id u = some p ↔ ∃ s, s ∈ ss ∧ s.on n id = some p := by
  constructor
  · intro hp
    unfold holds at hp
    cases hl : last n id u with
    | none => rw [hl] at hp; cases hp
    | some o =>
      obtain ⟨s, hs, hls⟩ := (last_unionOfName n id ss u o h).1 hl
      refine ⟨s, hs, ?_⟩
      rw [on_dropIdle, holds, hls, ← hl]
      exact hp
  · rintro ⟨s, hs, hp⟩
    rw [on_dropIdle, holds] at hp
    cases hl : last n id (dropIdle [] (block id s.ops)) with
    | none => rw [hl] at hp; cases hp
    | some o =>
      unfold holds
      rw [(last_unionOfName n id ss u o h).2 ⟨s, hs, hl⟩, ← hl]
      exact hp

theorem holds_unionOfNameBy (byClass : Str → Bool) (id : Str) (ss : List Tree)
    (u : List Op) (n : Node) (p : Str) (h : unionOfNameBy byClass id ss = some u) :
    holds n id u = some p ↔ ∃ s, s ∈ ss ∧ s.on n id = some p := by
  unfold unionOfNameBy at h
  split at h
  · exact holds_unionOfNameB id ss u n p h
  · exact holds_unionOfName id ss u n p h

theorem unionOfNameBy_id (byClass : Str → Bool) (id : Str) (ss : List Tree)
    (u : List Op) (o : Op) (h : unionOfNameBy byClass id ss = some u) (ho : o ∈ u) :
    o.id = id := by
  unfold unionOfNameBy at h
  split at h
  · exact unionOfNameB_id id ss u o h ho
  · exact unionOfName_id id ss u o h ho

/-- `union_of_sources()`: the lists `f` gives each name, one after the
other. -/
def gather (f : Str → Option (List Op)) : List Str → Option (List Op)
  | [] => some []
  | id :: rest =>
    match f id, gather f rest with
    | some u, some v => some (u ++ v)
    | _, _ => none

theorem gather_cons (f : Str → Option (List Op)) (id : Str) (rest : List Str)
    (w : List Op) (h : gather f (id :: rest) = some w) :
    ∃ u v, f id = some u ∧ gather f rest = some v ∧ w = u ++ v := by
  simp only [gather] at h
  cases hu : f id with
  | none => simp [hu] at h
  | some u =>
    cases hv : gather f rest with
    | none => simp [hu, hv] at h
    | some v =>
      simp only [hu, hv, Option.some.injEq] at h
      exact ⟨u, v, rfl, rfl, h.symm⟩

theorem gather_of (f : Str → Option (List Op)) (ids : List Str) (w : List Op)
    (h : gather f ids = some w) (id : Str) (hid : id ∈ ids) : ∃ u, f id = some u := by
  induction ids generalizing w with
  | nil => cases hid
  | cons x rest ih =>
    obtain ⟨u, v, hu, hv, _⟩ := gather_cons f x rest w h
    rcases List.mem_cons.1 hid with rfl | hid
    · exact ⟨u, hu⟩
    · exact ih v hv hid

theorem gather_mem (f : Str → Option (List Op))
    (hf : ∀ x u o, f x = some u → o ∈ u → o.id = x) (ids : List Str) (w : List Op)
    (h : gather f ids = some w) (o : Op) (ho : o ∈ w) : o.id ∈ ids := by
  induction ids generalizing w with
  | nil =>
    simp only [gather, Option.some.injEq] at h
    subst h
    cases ho
  | cons x rest ih =>
    obtain ⟨u, v, hu, hv, rfl⟩ := gather_cons f x rest w h
    rcases List.mem_append.1 ho with ho | ho
    · rw [hf x u o hu ho]
      exact List.mem_cons_self
    · exact List.mem_cons_of_mem _ (ih v hv ho)

theorem gather_last (f : Str → Option (List Op))
    (hf : ∀ x u o, f x = some u → o ∈ u → o.id = x) (n : Node) (id : Str)
    (ids : List Str) (w : List Op) (o : Op)
    (h : gather f ids = some w) (hl : last n id w = some o) :
    ∃ u, f id = some u ∧ last n id u = some o := by
  induction ids generalizing w with
  | nil =>
    simp only [gather, Option.some.injEq] at h
    subst h
    simp [last] at hl
  | cons x rest ih =>
    obtain ⟨u, v, hu, hv, rfl⟩ := gather_cons f x rest w h
    cases hr : last n id v with
    | some o' =>
      rw [last_append_some n id u v o' hr] at hl
      exact ih v hv (hr.trans hl)
    | none =>
      rw [last_append_none n id u v hr] at hl
      have ⟨ho, hreach⟩ := last_some n id u o hl
      have hid : o.id = id := by
        simp only [reaches, Bool.and_eq_true, beq_iff_eq] at hreach
        exact hreach.1
      have hx : x = id := (hf x u o hu ho).symm.trans hid
      exact ⟨u, hx ▸ hu, hl⟩

theorem gather_last_of (f : Str → Option (List Op))
    (hf : ∀ x u o, f x = some u → o ∈ u → o.id = x) (n : Node) (id : Str)
    (ids : List Str) (w u : List Op) (o : Op)
    (h : gather f ids = some w) (hid : id ∈ ids)
    (hu : f id = some u) (hl : last n id u = some o) :
    last n id w = some o := by
  induction ids generalizing w with
  | nil => cases hid
  | cons x rest ih =>
    obtain ⟨u', v, hu', hv, rfl⟩ := gather_cons f x rest w h
    cases hr : last n id v with
    | some o' =>
      obtain ⟨u'', hu'', hl''⟩ := gather_last f hf n id rest v o' hv hr
      rw [hu] at hu''
      cases hu''
      rw [last_append_some n id u' v o' hr, ← hl, hl'']
    | none =>
      rw [last_append_none n id u' v hr]
      rcases List.mem_cons.1 hid with rfl | hid
      · rw [hu] at hu'
        cases hu'
        exact hl
      · rw [ih v hv hid] at hr
        cases hr

/-- A node holds of a name in the lists gathered what it holds of the
name's own list, when each list is of its own name. -/
theorem holds_gather (f : Str → Option (List Op))
    (hf : ∀ x u o, f x = some u → o ∈ u → o.id = x) (n : Node) (id : Str)
    (ids : List Str) (w u : List Op) (h : gather f ids = some w) (hid : id ∈ ids)
    (hu : f id = some u) : holds n id w = holds n id u := by
  unfold holds
  cases hl : last n id u with
  | some o => rw [gather_last_of f hf n id ids w u o h hid hu hl]
  | none =>
    cases hw : last n id w with
    | none => rfl
    | some o =>
      obtain ⟨u', hu', hl'⟩ := gather_last f hf n id ids w o h hw
      rw [hu] at hu'
      cases hu'
      rw [hl] at hl'
      cases hl'

/-- A node holds nothing of a name the lists gathered are not of. -/
theorem holds_gather_none (f : Str → Option (List Op))
    (hf : ∀ x u o, f x = some u → o ∈ u → o.id = x) (n : Node) (id : Str)
    (ids : List Str) (w : List Op) (h : gather f ids = some w) (hid : id ∉ ids) :
    holds n id w = none := by
  unfold holds
  cases hl : last n id w with
  | none => rfl
  | some o =>
    have ⟨ho, hreach⟩ := last_some n id w o hl
    simp only [reaches, Bool.and_eq_true, beq_iff_eq] at hreach
    exact absurd (hreach.1 ▸ gather_mem f hf ids w h o ho) hid

/-- `union_of_sources()` with each name taken by its classes where
`byClass` says so: the tree that holds what the sources hold, or
nothing, a refusal. -/
def Tree.unionBy (byClass : Str → Bool) (ss : List Tree) : Option Tree :=
  (gather (fun id => unionOfNameBy byClass id ss) (names ss)).map Tree.mk

/-- With no name by its classes, `Tree.unionBy` is `Tree.union`. -/
theorem unionBy_selectors (ss : List Tree) :
    Tree.unionBy (fun _ => false) ss = Tree.union ss := by
  have : ∀ ids, gather (fun id => unionOfNameBy (fun _ => false) id ss) ids =
      unionNames ss ids := by
    intro ids
    induction ids with
    | nil => rfl
    | cons x rest ih =>
      rw [unionNames, ← ih]
      simp only [gather, unionOfNameBy, Bool.false_eq_true, ite_false]
      cases unionOfName x ss <;> cases gather (fun id => unionOfName id ss) rest <;> rfl
  simp only [Tree.unionBy, Tree.union, this]

/-- A union holds on a node what its sources hold there, whichever way
each name is taken. -/
theorem unionBy_on (byClass : Str → Bool) (ss : List Tree) (u : Tree) (n : Node)
    (id p : Str) (h : Tree.unionBy byClass ss = some u) :
    u.on n id = some p ↔ ∃ s, s ∈ ss ∧ s.on n id = some p := by
  unfold Tree.unionBy at h
  cases hw : gather (fun id => unionOfNameBy byClass id ss) (names ss) with
  | none => simp [hw] at h
  | some w =>
    simp only [hw, Option.map_some, Option.some.injEq] at h
    subst h
    have hf : ∀ x v o, unionOfNameBy byClass x ss = some v → o ∈ v → o.id = x :=
      fun x v o hv ho => unionOfNameBy_id byClass x ss v o hv ho
    by_cases hid : id ∈ names ss
    · obtain ⟨v, hv⟩ := gather_of _ _ w hw id hid
      rw [Tree.on, holds_gather _ hf n id _ w v hw hid hv]
      exact holds_unionOfNameBy byClass id ss v n p hv
    · rw [Tree.on, holds_gather_none _ hf n id _ w hw hid]
      constructor
      · intro h'
        cases h'
      · rintro ⟨s, hs, hp⟩
        rw [on_none_of_not_name ss s hs n id hid] at hp
        cases hp

/-- `Tree.unionBy` realizes the union it makes. -/
theorem unionBy_realizes (byClass : Str → Bool) (ss : List Tree) (u : Tree)
    (h : Tree.unionBy byClass ss = some u) : Realizes ss u := by
  have hd : Defined ss := by
    intro n id p q s t hs ht hsp htq
    have hp := (unionBy_on byClass ss u n id p h).2 ⟨s, hs, hsp⟩
    have hq := (unionBy_on byClass ss u n id q h).2 ⟨t, ht, htq⟩
    rw [hp] at hq
    exact Option.some.inj hq
  refine ⟨hd, fun n id => ?_⟩
  cases hu : u.on n id with
  | none =>
    symm
    rw [specOn_none]
    intro s hs
    cases hsp : s.on n id with
    | none => rfl
    | some p =>
      have := (unionBy_on byClass ss u n id p h).2 ⟨s, hs, hsp⟩
      rw [hu] at this
      cases this
  | some p =>
    symm
    exact (specOn_iff ss hd n id p).2 ((unionBy_on byClass ss u n id p h).1 hu)

/-! ### What the classes take and what they refuse -/

/-- Every name by its classes. -/
def byClasses : Str → Bool := fun _ => true

/-- The canary `Tree.union` refuses is taken by its classes. -/
theorem unionBy_canary :
    (Tree.unionBy byClasses [canary, ⟨[addEvery 1, deleteFor 1 1]⟩]).isSome = true := by
  decide

/-- So is the build added again after a delete. -/
theorem unionBy_readd :
    (Tree.unionBy byClasses
      [⟨[addEvery 1, deleteFor 1 1, addEvery 1]⟩, ⟨[addEvery 1]⟩]).isSome = true := by
  decide

/-- A build on every node with the same build on the nodes of one
architecture is still refused: the two reach different nodes, though
the first source is their union. -/
theorem unionBy_incomplete :
    Tree.unionBy byClasses [⟨[addEvery 1]⟩, ⟨[addFor 1 1]⟩] = none ∧
      Realizes [⟨[addEvery 1]⟩, ⟨[addFor 1 1]⟩] ⟨[addEvery 1]⟩ :=
  ⟨by decide, by decide⟩

/-- An add for two architectures in one source and an add for each in
another is refused too, though the first is their union: no part of
one reaches the nodes of a part of the other. -/
theorem unionBy_split :
    Tree.unionBy byClasses
        [⟨[⟨false, [0], [1], ⟨[], [], [[1], [2]], [], []⟩⟩]⟩,
          ⟨[addFor 1 1, addFor 1 2]⟩] = none ∧
      Realizes
        [⟨[⟨false, [0], [1], ⟨[], [], [[1], [2]], [], []⟩⟩]⟩,
          ⟨[addFor 1 1, addFor 1 2]⟩]
        ⟨[⟨false, [0], [1], ⟨[], [], [[1], [2]], [], []⟩⟩]⟩ :=
  ⟨by decide, by decide⟩

end Shirudo.TreeClass
