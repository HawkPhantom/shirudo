-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Shirudo.TreeOverlap

/-!
A merged tree as the union of what its sources hold. `minFrom` follows
`run_mark()` of tools/shirudo-build/tree-snapshot.c, the rule a snapshot
keeps operations by, and `Tree.min` is the tree of what it keeps.
`Tree.union` follows the union `tree_union_plan()` of
tools/shirudo-build/tree-merge.c takes of any number of sources. For
one upatch name the operations a source keeps are its block.
`dropIdle` follows `union_drop_idle()`, which leaves out of a block a
delete that no add before it meets on a node, and `partsFrom` follows
`union_parts()`, which cuts a block into parts wherever no node meets
an operation before the cut and one after it.
`held` and `unionBlocks` follow the two loops of `union_by_selectors()`,
which takes a name whose selectors tell more classes of nodes apart than
`TREE_CLASSES_MAX` (`Shirudo.TreeClass` takes the others): `held`
compares a part with each part taken so far, as `union_apart()` does for
two that differ, and `unionBlocks` goes through the parts in the order
of the sources. An equal part is taken once, a part no node
meets with another is taken beside it, and any other pair is refused.
`unionNames` follows `union_of_sources()`, which does so for every name
the sources hold. The model counts no comparisons: the C also refuses a
union whose comparisons of selectors pass `TREE_UNION_MAX_WORK`.

`t.on n` is the payload of each upatch a node holds after the
operations of `t`, and `s ≈ t` says that two trees load the same on
every node. The theorems show that a snapshot's tree loads what the
whole log does (`min_equiv`), which sources have a union
(`union_defined_iff`), that a delete no add before it meets on a node
is none of a source's units (`units_snoc_idle`) and changes nothing a
node holds (`holds_dropIdle`), that a node holds of a union what its
sources give it (`union_on`), and from the two that neither the order of the
sources nor a source named twice changes a union, and that a source may
be replaced by one that loads the same and by its snapshot. The parts
of a union are the parts of its sources (`parts_union`), so a union
named as a source is refused or made, and loads, as its own sources in
its place (`union_flat_defined`, `union_flat`, `union_assoc`).
-/

namespace Shirudo.TreeUnion

open Shirudo.TreeOverlap

deriving instance DecidableEq for Pair
deriving instance DecidableEq for Selector

/-- An operation of a publication, as far as a node's loaded set and a
snapshot read it: whether its `op` is `delete`, its upatch name, the
`payload_sha256` of its artifact and its selector. -/
structure Op where
  delete : Bool
  id : Str
  payload : Str
  selector : Selector
deriving DecidableEq

/-! ### What a node holds of a upatch name -/

/-- The operation is of the upatch and its selector matches the node. -/
def reaches (n : Node) (id : Str) (op : Op) : Bool :=
  op.id == id && selectorMatches n op.selector

/-- The last operation of the upatch that reaches the node. -/
def last (n : Node) (id : Str) : List Op → Option Op
  | [] => none
  | op :: rest =>
    match last n id rest with
    | some o => some o
    | none => if reaches n id op then some op else none

/-- What an operation leaves loaded: an add its payload, a delete or no
operation nothing. -/
def says : Option Op → Option Str
  | none => none
  | some op => if op.delete then none else some op.payload

/-- The payload of the upatch a node holds after the operations. -/
def holds (n : Node) (id : Str) (ops : List Op) : Option Str :=
  says (last n id ops)

/-- One operation applied to what the node holds of the upatch. -/
def step (n : Node) (id : Str) (held : Option Str) (op : Op) : Option Str :=
  if reaches n id op then says (some op) else held

theorem foldl_step (n : Node) (id : Str) (ops : List Op) (held : Option Str) :
    ops.foldl (step n id) held =
      match last n id ops with
      | some o => says (some o)
      | none => held := by
  induction ops generalizing held with
  | nil => rfl
  | cons op rest ih =>
    simp only [List.foldl_cons, ih, last]
    cases last n id rest with
    | some o => rfl
    | none =>
      simp only [step]
      cases reaches n id op <;> rfl

/-- `holds` is the operations applied in order to a node that holds
nothing. -/
theorem holds_eq_foldl (n : Node) (id : Str) (ops : List Op) :
    holds n id ops = ops.foldl (step n id) none := by
  rw [foldl_step, holds]
  cases last n id ops <;> rfl

theorem last_none_iff (n : Node) (id : Str) (ops : List Op) :
    last n id ops = none ↔ ∀ op, op ∈ ops → reaches n id op = false := by
  induction ops with
  | nil => simp [last]
  | cons op rest ih =>
    simp only [last, List.mem_cons, forall_eq_or_imp]
    cases hr : last n id rest with
    | some o =>
      simp only [reduceCtorEq, false_iff, not_and]
      intro _ h
      exact absurd (ih.2 h) (by rw [hr]; simp)
    | none =>
      have := ih.1 hr
      cases hop : reaches n id op
      · simpa using this
      · simp

theorem last_some (n : Node) (id : Str) (ops : List Op) (o : Op)
    (h : last n id ops = some o) : o ∈ ops ∧ reaches n id o = true := by
  induction ops with
  | nil => simp [last] at h
  | cons op rest ih =>
    simp only [last] at h
    cases hr : last n id rest with
    | some o' =>
      rw [hr] at h
      cases h
      exact ⟨List.mem_cons_of_mem _ (ih hr).1, (ih hr).2⟩
    | none =>
      rw [hr] at h
      cases hop : reaches n id op with
      | false => simp [hop] at h
      | true =>
        simp only [hop, ite_true, Option.some.injEq] at h
        subst h
        exact ⟨List.mem_cons_self, hop⟩

theorem last_append (n : Node) (id : Str) (a b : List Op) :
    last n id (a ++ b) =
      match last n id b with
      | some o => some o
      | none => last n id a := by
  induction a with
  | nil => cases h : last n id b <;> simp [last, h]
  | cons op rest ih =>
    simp only [List.cons_append, last, ih]
    cases last n id b <;> rfl

/-! ### The operations a snapshot keeps -/

/-- The test of `tree_add_withdrawn()`: a delete of the same upatch
whose selector covers the add's. -/
def ends (add later : Op) : Bool :=
  later.delete && later.id == add.id && covers later.selector add.selector

/-- `run_mark()`: an add stays until a later delete ends it, a delete
while an add of its upatch before it stays; `seen` names the upatches
with such an add. -/
def minFrom (seen : List Str) : List Op → List Op
  | [] => []
  | op :: rest =>
    if op.delete then
      if op.id ∈ seen then op :: minFrom seen rest else minFrom seen rest
    else if rest.any (ends op) then minFrom seen rest
    else op :: minFrom (op.id :: seen) rest

theorem minFrom_subset (seen : List Str) (ops : List Op) (op : Op)
    (h : op ∈ minFrom seen ops) : op ∈ ops := by
  induction ops generalizing seen with
  | nil => simp [minFrom] at h
  | cons x rest ih =>
    simp only [minFrom] at h
    split at h
    · split at h
      · rcases List.mem_cons.1 h with rfl | h
        · exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ (ih seen h)
      · exact List.mem_cons_of_mem _ (ih seen h)
    · split at h
      · exact List.mem_cons_of_mem _ (ih seen h)
      · rcases List.mem_cons.1 h with rfl | h
        · exact List.mem_cons_self
        · exact List.mem_cons_of_mem _ (ih _ h)

theorem last_minFrom_none (n : Node) (id : Str) (seen : List Str)
    (ops : List Op) (h : last n id ops = none) :
    last n id (minFrom seen ops) = none := by
  rw [last_none_iff] at h ⊢
  exact fun op hop => h op (minFrom_subset seen ops op hop)

/-- A cons whose head does not come last keeps the last of its tail. -/
theorem last_cons_some (n : Node) (id : Str) (op o : Op) (rest : List Op)
    (h : last n id rest = some o) : last n id (op :: rest) = some o := by
  simp [last, h]

theorem last_cons_none (n : Node) (id : Str) (op : Op) (rest : List Op)
    (h : last n id rest = none) :
    last n id (op :: rest) = if reaches n id op then some op else none := by
  simp [last, h]

/-- An add that reaches a node last is not ended: the delete that ends
it would reach the node after it. -/
theorem last_add_not_ended (n : Node) (id : Str) (a : Op) (rest : List Op)
    (hr : last n id rest = none) (ha : reaches n id a = true) :
    rest.any (ends a) = false := by
  rw [Bool.eq_false_iff]
  intro hany
  obtain ⟨d, hd, he⟩ := List.any_eq_true.1 hany
  simp only [ends, Bool.and_eq_true, beq_iff_eq] at he
  simp only [reaches, Bool.and_eq_true, beq_iff_eq] at ha
  have : reaches n id d = true := by
    simp only [reaches, Bool.and_eq_true, beq_iff_eq]
    exact ⟨he.1.2.trans ha.1, covers_sound n d.selector a.selector he.2 ha.2⟩
  rw [(last_none_iff n id rest).1 hr d hd] at this
  cases this

theorem last_minFrom_add (n : Node) (id : Str) (ops : List Op) (seen : List Str)
    (a : Op) (h : last n id ops = some a) (hadd : a.delete = false) :
    last n id (minFrom seen ops) = some a := by
  induction ops generalizing seen with
  | nil => simp [last] at h
  | cons op rest ih =>
    cases hr : last n id rest with
    | some o =>
      have ho : o = a := by simpa [last, hr] using h
      subst ho
      simp only [minFrom]
      split
      · split
        · exact last_cons_some n id op o _ (ih seen hr)
        · exact ih seen hr
      · split
        · exact ih seen hr
        · exact last_cons_some n id op o _ (ih _ hr)
    | none =>
      rw [last_cons_none n id op rest hr] at h
      cases hop : reaches n id op with
      | false => simp [hop] at h
      | true =>
        simp only [hop, ite_true, Option.some.injEq] at h
        subst h
        simp only [minFrom, hadd, Bool.false_eq_true, ite_false,
          last_add_not_ended n id op rest hr hop]
        rw [last_cons_none n id op _ (last_minFrom_none n id _ rest hr), hop]
        rfl

theorem last_minFrom_delete (n : Node) (id : Str) (ops : List Op)
    (seen : List Str) (d : Op) (h : last n id ops = some d)
    (hdel : d.delete = true) :
    (id ∈ seen → last n id (minFrom seen ops) = some d) ∧
      says (last n id (minFrom seen ops)) = none := by
  induction ops generalizing seen with
  | nil => simp [last] at h
  | cons op rest ih =>
    cases hr : last n id rest with
    | some o =>
      have ho : o = d := by simpa [last, hr] using h
      subst ho
      have keep : ∀ s, (id ∈ s → last n id (minFrom s rest) = some o) →
          says (last n id (minFrom s rest)) = none → op.delete = true →
          (id ∈ s → last n id (op :: minFrom s rest) = some o) ∧
            says (last n id (op :: minFrom s rest)) = none := by
        intro s h1 h2 hop
        refine ⟨fun hs => last_cons_some n id op o _ (h1 hs), ?_⟩
        cases hx : last n id (minFrom s rest) with
        | some o' => rw [last_cons_some n id op o' _ hx, ← hx]; exact h2
        | none =>
          rw [last_cons_none n id op _ hx]
          cases reaches n id op <;> simp [says, hop]
      simp only [minFrom]
      split
      · rename_i hop
        split
        · exact keep seen (ih seen hr).1 (ih seen hr).2 hop
        · exact ih seen hr
      · split
        · exact ih seen hr
        · cases hreach : reaches n id op with
          | true =>
            have hid : op.id = id := by
              simp only [reaches, Bool.and_eq_true, beq_iff_eq] at hreach
              exact hreach.1
            have hl := (ih (op.id :: seen) hr).1 (by simp [hid])
            exact ⟨fun _ => last_cons_some n id op o _ hl, by
              rw [last_cons_some n id op o _ hl]; simp [says, hdel]⟩
          | false =>
            have ih' := ih (op.id :: seen) hr
            have same : last n id (op :: minFrom (op.id :: seen) rest) =
                last n id (minFrom (op.id :: seen) rest) := by
              cases hx : last n id (minFrom (op.id :: seen) rest) with
              | some o' => exact last_cons_some n id op o' _ hx
              | none => rw [last_cons_none n id op _ hx, hreach]; rfl
            rw [same]
            exact ⟨fun hs => ih'.1 (List.mem_cons_of_mem _ hs), ih'.2⟩
    | none =>
      rw [last_cons_none n id op rest hr] at h
      cases hop : reaches n id op with
      | false => simp [hop] at h
      | true =>
        simp only [hop, ite_true, Option.some.injEq] at h
        subst h
        have hid : op.id = id := by
          simp only [reaches, Bool.and_eq_true, beq_iff_eq] at hop
          exact hop.1
        have hx := last_minFrom_none n id seen rest hr
        simp only [minFrom, hdel, ite_true]
        split
        · rw [last_cons_none n id op _ hx, hop]
          exact ⟨fun _ => rfl, by simp [says, hdel]⟩
        · rename_i hns
          rw [hx]
          exact ⟨fun hs => absurd (hid ▸ hs) hns, rfl⟩

/-- A node loads from the operations a snapshot keeps what it loads from
all of them. -/
theorem holds_minFrom (n : Node) (id : Str) (ops : List Op) :
    holds n id (minFrom [] ops) = holds n id ops := by
  unfold holds
  cases h : last n id ops with
  | none => rw [last_minFrom_none n id [] ops h]
  | some o =>
    cases hd : o.delete with
    | false => rw [last_minFrom_add n id ops [] o h hd]
    | true =>
      rw [(last_minFrom_delete n id ops [] o h hd).2]
      simp [says, hd]

theorem minFrom_idem (seen : List Str) (ops : List Op) :
    minFrom seen (minFrom seen ops) = minFrom seen ops := by
  induction ops generalizing seen with
  | nil => rfl
  | cons op rest ih =>
    cases hd : op.delete with
    | true =>
      by_cases hs : op.id ∈ seen
      · have e : ∀ l, minFrom seen (op :: l) = op :: minFrom seen l :=
          fun l => by simp [minFrom, hd, hs]
        rw [e, e, ih]
      · have e : ∀ l, minFrom seen (op :: l) = minFrom seen l :=
          fun l => by simp [minFrom, hd, hs]
        rw [e, ih]
    | false =>
      cases he : rest.any (ends op) with
      | true =>
        have e : minFrom seen (op :: rest) = minFrom seen rest := by
          simp [minFrom, hd, he]
        rw [e, ih]
      | false =>
        have hk : (minFrom (op.id :: seen) rest).any (ends op) = false := by
          rw [Bool.eq_false_iff]
          intro hany
          obtain ⟨d, hm, hend⟩ := List.any_eq_true.1 hany
          have := List.any_eq_true.2 ⟨d, minFrom_subset _ rest d hm, hend⟩
          rw [he] at this
          cases this
        have e : ∀ l, l.any (ends op) = false →
            minFrom seen (op :: l) = op :: minFrom (op.id :: seen) l :=
          fun l hl => by simp [minFrom, hd, hl]
        rw [e rest he, e _ hk, ih]

/-! ### A tree, what it loads on a node and its snapshot -/

/-- A tree as far as a node's loaded set and a snapshot read it: its
operations in order. -/
structure Tree where
  ops : List Op
deriving DecidableEq

/-- `t.on n`: the payload of each upatch the node holds after the
operations of the tree. -/
def Tree.on (t : Tree) (n : Node) (id : Str) : Option Str :=
  holds n id t.ops

/-- `s ≈ t`: the two trees load the same on every node. -/
instance : HasEquiv Tree := ⟨fun s t => ∀ n, s.on n = t.on n⟩

theorem equiv_iff (s t : Tree) :
    s ≈ t ↔ ∀ n id, s.on n id = t.on n id :=
  ⟨fun h n id => congrFun (h n) id, fun h n => funext (h n)⟩

/-- The tree of the operations in effect, a snapshot's. -/
def Tree.min (t : Tree) : Tree := ⟨minFrom [] t.ops⟩

/-- `min t ≈ t`: a node loads from the operations a snapshot keeps what
it loads from all of them. -/
theorem min_equiv (t : Tree) : t.min ≈ t :=
  (equiv_iff _ _).2 fun n id => holds_minFrom n id t.ops

/-- A snapshot of what a snapshot keeps keeps all of it. -/
theorem min_idem (t : Tree) : t.min.min = t.min := by
  simp only [Tree.min, minFrom_idem]

/-! ### The blocks of a upatch name -/

/-- The operations of one upatch, in order. -/
def block (id : Str) (ops : List Op) : List Op :=
  ops.filter (fun op => op.id == id)

theorem last_block (n : Node) (id : Str) (ops : List Op) :
    last n id (block id ops) = last n id ops := by
  induction ops with
  | nil => rfl
  | cons op rest ih =>
    unfold block at ih ⊢
    simp only [List.filter_cons]
    cases hid : op.id == id with
    | true => simp only [ite_true, last, ih]
    | false =>
      simp only [Bool.false_eq_true, ite_false, ih, last, reaches, hid,
        Bool.false_and]
      cases last n id rest <;> rfl

/-- No node meets an operation of `a` and one of `b`. -/
def apart (a b : List Op) : Bool :=
  a.all (fun x => b.all (fun y => disjoint x.selector y.selector))

theorem apart_comm (a b : List Op) : apart a b = apart b a := by
  rw [Bool.eq_iff_iff]
  simp only [apart, List.all_eq_true]
  constructor
  · intro h y hy x hx
    rw [disjoint_comm]
    exact h x hx y hy
  · intro h x hx y hy
    rw [disjoint_comm]
    exact h y hy x hx

theorem apart_last (n : Node) (id : Str) (a b : List Op) (x y : Op)
    (h : apart a b = true) (hx : last n id a = some x)
    (hy : last n id b = some y) : False := by
  have ⟨hxa, hxr⟩ := last_some n id a x hx
  have ⟨hyb, hyr⟩ := last_some n id b y hy
  simp only [apart, List.all_eq_true] at h
  simp only [reaches, Bool.and_eq_true] at hxr hyr
  exact disjoint_sound n x.selector y.selector (h x hxa y hyb) ⟨hxr.2, hyr.2⟩

theorem last_append_some (n : Node) (id : Str) (a b : List Op) (o : Op)
    (h : last n id b = some o) : last n id (a ++ b) = some o := by
  rw [last_append, h]

theorem last_append_none (n : Node) (id : Str) (a b : List Op)
    (h : last n id b = none) : last n id (a ++ b) = last n id a := by
  rw [last_append, h]

/-- Parts of which any two are the same or met by no node together. -/
def Compatible (bs : List (List Op)) : Prop :=
  ∀ x, x ∈ bs → ∀ y, y ∈ bs → x = y ∨ apart x y = true

/-! ### The parts of a block -/

theorem apart_nil (a : List Op) : apart a [] = true := by
  simp [apart]

theorem apart_append (a b c : List Op) :
    apart a (b ++ c) = true ↔ apart a b = true ∧ apart a c = true := by
  simp only [apart, List.all_eq_true, List.mem_append]
  exact ⟨fun h => ⟨fun x hx y hy => h x hx y (Or.inl hy),
      fun x hx y hy => h x hx y (Or.inr hy)⟩,
    fun h x hx y hy => hy.elim (h.1 x hx y) (h.2 x hx y)⟩

theorem apart_subset (a b a' b' : List Op) (h : apart a b = true)
    (ha : ∀ x, x ∈ a' → x ∈ a) (hb : ∀ y, y ∈ b' → y ∈ b) :
    apart a' b' = true := by
  simp only [apart, List.all_eq_true] at h ⊢
  exact fun x hx y hy => h x (ha x hx) y (hb y hy)

/-- `union_parts()`: the operations of a block from `cur` on, cut
after each operation where no node meets one up to it and one after
it. -/
def partsFrom (cur : List Op) : List Op → List (List Op)
  | [] => if cur.isEmpty then [] else [cur]
  | op :: rest =>
    if apart (cur ++ [op]) rest then (cur ++ [op]) :: partsFrom [] rest
    else partsFrom (cur ++ [op]) rest

/-- The parts of a block: its operations in order, cut wherever no node
meets an operation before the cut and one after it. -/
def parts (b : List Op) : List (List Op) := partsFrom [] b

theorem flatten_partsFrom (cur xs : List Op) :
    (partsFrom cur xs).flatten = cur ++ xs := by
  induction xs generalizing cur with
  | nil =>
    simp only [partsFrom]
    split
    · rename_i h
      simp [List.isEmpty_iff.1 h]
    · simp
  | cons op rest ih =>
    simp only [partsFrom]
    split
    · simp [ih]
    · simp [ih]

theorem flatten_parts (b : List Op) : (parts b).flatten = b := by
  simp [parts, flatten_partsFrom]

theorem compatible_partsFrom (cur xs : List Op) :
    Compatible (partsFrom cur xs) := by
  induction xs generalizing cur with
  | nil =>
    simp only [partsFrom]
    split
    · exact fun x hx => by cases hx
    · intro x hx y hy
      rw [List.mem_singleton.1 hx, List.mem_singleton.1 hy]
      exact Or.inl rfl
  | cons op rest ih =>
    simp only [partsFrom]
    split
    · rename_i ha
      have later : ∀ q, q ∈ partsFrom [] rest →
          apart (cur ++ [op]) q = true := fun q hq =>
        apart_subset _ _ _ _ ha (fun _ h => h) fun y hy => by
          have : y ∈ (partsFrom [] rest).flatten :=
            List.mem_flatten.2 ⟨q, hq, hy⟩
          simpa [flatten_partsFrom] using this
      intro x hx y hy
      rcases List.mem_cons.1 hx with rfl | hx
      · rcases List.mem_cons.1 hy with rfl | hy
        · exact Or.inl rfl
        · exact Or.inr (later y hy)
      · rcases List.mem_cons.1 hy with rfl | hy
        · exact Or.inr (by rw [apart_comm]; exact later x hx)
        · exact ih [] x hx y hy
    · exact ih _

theorem compatible_parts (b : List Op) : Compatible (parts b) :=
  compatible_partsFrom [] b

/-- A list of operations no cut divides. -/
def Uncut (p : List Op) : Prop :=
  ∀ s t, s ≠ [] → t ≠ [] → p = s ++ t → apart s t = false

theorem append_singleton_split (cur s t : List Op) (op : Op)
    (h : cur ++ [op] = s ++ t) (ht : t ≠ []) :
    ∃ t0, t = t0 ++ [op] ∧ cur = s ++ t0 := by
  rcases List.eq_nil_or_concat t with rfl | ⟨t0, b, rfl⟩
  · exact absurd rfl ht
  · rw [List.concat_eq_append] at h ⊢
    rw [← List.append_assoc] at h
    obtain ⟨h1, h2⟩ := List.append_inj' h rfl
    cases h2
    exact ⟨t0, rfl, h1⟩

/-- What `partsFrom` has read of a part did not end it. -/
def Open (cur xs : List Op) : Prop :=
  ∀ s t, s ≠ [] → cur = s ++ t → apart s (t ++ xs) = false

theorem partsFrom_uncut (cur xs : List Op) (hopen : Open cur xs) :
    ∀ p, p ∈ partsFrom cur xs → p ≠ [] ∧ Uncut p := by
  induction xs generalizing cur with
  | nil =>
    intro p hp
    simp only [partsFrom] at hp
    split at hp
    · cases hp
    · rename_i hne
      have hc : cur ≠ [] := fun h => hne (by simp [h])
      have := hopen cur [] hc (by simp)
      rw [List.append_nil, apart_nil] at this
      cases this
  | cons op rest ih =>
    have hnil : Open [] rest := fun s t hs h => by
      cases s with
      | nil => exact absurd rfl hs
      | cons _ _ => cases h
    intro p hp
    simp only [partsFrom] at hp
    split at hp
    · rename_i ha
      rcases List.mem_cons.1 hp with rfl | hp
      · refine ⟨by simp, fun s t hs ht h => ?_⟩
        obtain ⟨t0, rfl, hcur⟩ := append_singleton_split cur s t op h ht
        have hfalse := hopen s t0 hs hcur
        rw [Bool.eq_false_iff]
        intro hst
        have hrest : apart s rest = true :=
          apart_subset _ _ _ _ ha (fun x hx => by
            rw [hcur]; simp [hx]) fun _ h => h
        have : apart s (t0 ++ op :: rest) = true := by
          have e : t0 ++ op :: rest = (t0 ++ [op]) ++ rest := by simp
          rw [e]
          exact (apart_append _ _ _).2 ⟨hst, hrest⟩
        rw [hfalse] at this
        cases this
      · exact ih [] hnil p hp
    · rename_i ha
      refine ih (cur ++ [op]) (fun s t hs h => ?_) p hp
      by_cases ht : t = []
      · subst ht
        rw [List.append_nil] at h
        rw [← h, List.nil_append]
        exact Bool.eq_false_iff.2 ha
      · obtain ⟨t0, rfl, hcur⟩ := append_singleton_split cur s t op h ht
        have e : (t0 ++ [op]) ++ rest = t0 ++ op :: rest := by simp
        rw [e]
        exact hopen s t0 hs hcur

theorem parts_uncut (b p : List Op) (hp : p ∈ parts b) :
    p ≠ [] ∧ Uncut p :=
  partsFrom_uncut [] b (fun s t hs h => by
    cases s with
    | nil => exact absurd rfl hs
    | cons _ _ => cases h) p hp

/-- Parts each of which no node meets with a later one. -/
def Apart : List (List Op) → Prop
  | [] => True
  | k :: rest => (∀ q, q ∈ rest → apart k q = true) ∧ Apart rest

theorem apart_snoc (kept : List (List Op)) (b : List Op) (hk : Apart kept)
    (hb : ∀ k, k ∈ kept → apart k b = true) : Apart (kept ++ [b]) := by
  induction kept with
  | nil =>
    show (∀ q, q ∈ [] → apart b q = true) ∧ True
    exact ⟨fun q hq => (by cases hq), trivial⟩
  | cons k rest ih =>
    show (∀ q, q ∈ rest ++ [b] → apart k q = true) ∧ Apart (rest ++ [b])
    refine ⟨fun q hq => ?_,
      ih hk.2 fun x hx => hb x (List.mem_cons_of_mem _ hx)⟩
    rcases List.mem_append.1 hq with hq | hq
    · exact hk.1 q hq
    · rw [List.mem_singleton.1 hq]
      exact hb k List.mem_cons_self

theorem partsFrom_part (cur v rest : List Op) (hv : v ≠ [])
    (hu : Uncut (cur ++ v)) (ha : apart (cur ++ v) rest = true) :
    partsFrom cur (v ++ rest) = (cur ++ v) :: partsFrom [] rest := by
  induction v generalizing cur with
  | nil => exact absurd rfl hv
  | cons op v' ih =>
    by_cases hv' : v' = []
    · subst hv'
      simp only [List.cons_append, List.nil_append, partsFrom, ha, ite_true]
    · have hcut : ¬apart (cur ++ [op]) (v' ++ rest) = true := by
        intro h
        have := hu (cur ++ [op]) v' (by simp) hv' (by simp)
        rw [((apart_append _ _ _).1 h).1] at this
        cases this
      have e : cur ++ op :: v' = (cur ++ [op]) ++ v' := by simp
      rw [List.cons_append, partsFrom]
      simp only [Bool.eq_false_iff.2 hcut, Bool.false_eq_true, ↓reduceIte]
      rw [ih (cur ++ [op]) hv' (e ▸ hu) (e ▸ ha), e]

/-- The parts of parts put one after the other are those parts, where
no node meets two of them. -/
theorem parts_flatten (ks : List (List Op))
    (hk : ∀ k, k ∈ ks → k ≠ [] ∧ Uncut k) (ha : Apart ks) :
    parts ks.flatten = ks := by
  induction ks with
  | nil => rfl
  | cons k rest ih =>
    have hkr : apart k rest.flatten = true := by
      simp only [apart, List.all_eq_true]
      intro x hx y hy
      obtain ⟨q, hq, hyq⟩ := List.mem_flatten.1 hy
      have := ha.1 q hq
      simp only [apart, List.all_eq_true] at this
      exact this x hx y hyq
    have := partsFrom_part [] k rest.flatten (hk k List.mem_cons_self).1
      (by simpa using (hk k List.mem_cons_self).2) (by simpa using hkr)
    unfold parts at ih ⊢
    rw [List.flatten_cons, this, List.nil_append,
      ih (fun q hq => hk q (List.mem_cons_of_mem _ hq)) ha.2]

/-! ### A delete that unloads nothing -/

/-- `union_drop_idle()`: the block without a delete that no add before
it meets on a node; `adds` are the adds before. -/
def dropIdle (adds : List Op) : List Op → List Op
  | [] => []
  | op :: rest =>
    if op.delete && apart adds [op] then dropIdle adds rest
    else op :: dropIdle (if op.delete then adds else adds ++ [op]) rest

theorem dropIdle_subset (adds ops : List Op) (o : Op)
    (h : o ∈ dropIdle adds ops) : o ∈ ops := by
  induction ops generalizing adds with
  | nil => simp [dropIdle] at h
  | cons op rest ih =>
    simp only [dropIdle] at h
    split at h
    · exact List.mem_cons_of_mem _ (ih adds h)
    · rcases List.mem_cons.1 h with rfl | h
      · exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (ih _ h)

/-- A node that holds a upatch got it from one of `adds`, so a delete
`dropIdle` leaves out finds nothing to unload on it. -/
theorem foldl_dropIdle (n : Node) (id : Str) (adds ops : List Op)
    (held : Option Str)
    (h : held ≠ none → ∃ a, a ∈ adds ∧ selectorMatches n a.selector = true) :
    (dropIdle adds ops).foldl (step n id) held = ops.foldl (step n id) held := by
  induction ops generalizing adds held with
  | nil => rfl
  | cons op rest ih =>
    simp only [dropIdle]
    split
    · rename_i hidle
      simp only [Bool.and_eq_true] at hidle
      have hs : step n id held op = held := by
        unfold step
        cases hr : reaches n id op with
        | false => rfl
        | true =>
          cases hh : held with
          | none => simp [says, hidle.1]
          | some p =>
            obtain ⟨a, ha, hm⟩ := h (by simp [hh])
            simp only [reaches, Bool.and_eq_true] at hr
            have hd : disjoint a.selector op.selector = true := by
              simp only [apart, List.all_eq_true, List.mem_singleton] at hidle
              exact hidle.2 a ha op rfl
            exact (disjoint_sound n _ _ hd ⟨hm, hr.2⟩).elim
      rw [List.foldl_cons, hs]
      exact ih adds held h
    · rw [List.foldl_cons, List.foldl_cons]
      refine ih _ _ fun hne => ?_
      unfold step at hne
      cases hr : reaches n id op with
      | false =>
        rw [hr] at hne
        obtain ⟨a, ha, hm⟩ := h (by simpa using hne)
        cases hd : op.delete
        · exact ⟨a, by simp [ha], hm⟩
        · exact ⟨a, by simpa using ha, hm⟩
      | true =>
        simp only [hr, ite_true, says] at hne
        cases hd : op.delete with
        | true => simp [hd] at hne
        | false =>
          simp only [reaches, Bool.and_eq_true] at hr
          exact ⟨op, by simp, hr.2⟩

/-- A node holds after a block without its idle deletes what it holds
after the block. -/
theorem holds_dropIdle (n : Node) (id : Str) (ops : List Op) :
    holds n id (dropIdle [] ops) = holds n id ops := by
  rw [holds_eq_foldl, holds_eq_foldl]
  exact foldl_dropIdle n id [] ops none fun h => absurd rfl h

/-- Whether `dropIdle adds` leaves the operations as they are. -/
def noIdle (adds : List Op) : List Op → Bool
  | [] => true
  | op :: rest =>
    if op.delete then !apart adds [op] && noIdle adds rest
    else noIdle (adds ++ [op]) rest

theorem noIdle_dropIdle (adds ops : List Op) : noIdle adds (dropIdle adds ops) = true := by
  induction ops generalizing adds with
  | nil => rfl
  | cons op rest ih =>
    simp only [dropIdle]
    split
    · exact ih adds
    · rename_i hk
      cases hd : op.delete with
      | true =>
        simp only [hd, Bool.true_and, Bool.not_eq_true] at hk
        simp [noIdle, hd, hk, ih]
      | false => simp [noIdle, hd, ih]

theorem dropIdle_of_noIdle (adds ops : List Op) (h : noIdle adds ops = true) :
    dropIdle adds ops = ops := by
  induction ops generalizing adds with
  | nil => rfl
  | cons op rest ih =>
    cases hd : op.delete with
    | true =>
      simp only [noIdle, hd, ite_true, Bool.and_eq_true, Bool.not_eq_true'] at h
      simp [dropIdle, hd, h.1, ih adds h.2]
    | false =>
      simp only [noIdle, hd, Bool.false_eq_true, ite_false] at h
      simp [dropIdle, hd, ih _ h]

/-- More adds before make no delete idle. -/
theorem noIdle_mono (adds adds' ops : List Op) (h : noIdle adds ops = true)
    (hs : ∀ a, a ∈ adds → a ∈ adds') : noIdle adds' ops = true := by
  induction ops generalizing adds adds' with
  | nil => rfl
  | cons op rest ih =>
    cases hd : op.delete with
    | true =>
      simp only [noIdle, hd, ite_true, Bool.and_eq_true, Bool.not_eq_true'] at h ⊢
      refine ⟨?_, ih adds adds' h.2 hs⟩
      rw [Bool.eq_false_iff]
      intro ha
      exact absurd (apart_subset _ _ _ _ ha hs fun _ h => h) (by rw [h.1]; simp)
    | false =>
      simp only [noIdle, hd, Bool.false_eq_true, ite_false] at h ⊢
      exact ih _ _ h fun a ha => by
        rcases List.mem_append.1 ha with ha | ha
        · exact List.mem_append_left _ (hs a ha)
        · exact List.mem_append_right _ ha

theorem noIdle_append (adds a b : List Op) :
    noIdle adds (a ++ b) = true ↔
      noIdle adds a = true ∧ noIdle (adds ++ a.filter (!·.delete)) b = true := by
  induction a generalizing adds with
  | nil => simp [noIdle]
  | cons op rest ih =>
    cases hd : op.delete with
    | true =>
      simp only [List.cons_append, noIdle, hd, ite_true, Bool.and_eq_true,
        List.filter_cons, Bool.not_true, Bool.false_eq_true, ite_false, ih]
      exact and_assoc.symm
    | false =>
      simp only [List.cons_append, noIdle, hd, Bool.false_eq_true, ite_false,
        List.filter_cons, Bool.not_false, ite_true, ih, List.append_assoc,
        List.nil_append]

/-- Adds no operation of a list meets add nothing it needs. -/
theorem noIdle_apart (adds more ops : List Op)
    (h : noIdle (adds ++ more) ops = true) (ha : apart more ops = true) :
    noIdle adds ops = true := by
  induction ops generalizing adds with
  | nil => rfl
  | cons op rest ih =>
    have hr : apart more rest = true :=
      apart_subset _ _ _ _ ha (fun _ h => h) fun _ h => List.mem_cons_of_mem _ h
    cases hd : op.delete with
    | true =>
      simp only [noIdle, hd, ite_true, Bool.and_eq_true, Bool.not_eq_true'] at h ⊢
      refine ⟨?_, ih adds h.2 hr⟩
      rw [Bool.eq_false_iff]
      intro hap
      have hm : apart more [op] = true :=
        apart_subset _ _ _ _ ha (fun _ h => h) fun y hy => by
          rw [List.mem_singleton.1 hy]; exact List.mem_cons_self
      have : apart (adds ++ more) [op] = true := by
        rw [apart_comm, apart_append]
        exact ⟨by rw [apart_comm]; exact hap, by rw [apart_comm]; exact hm⟩
      rw [h.1] at this
      cases this
    | false =>
      simp only [noIdle, hd, Bool.false_eq_true, ite_false] at h ⊢
      exact ih (adds ++ [op]) (noIdle_mono _ _ _ h fun a ha => by
        simp only [List.mem_append, List.mem_singleton] at ha ⊢
        rcases ha with (ha | ha) | ha
        · exact Or.inl (Or.inl ha)
        · exact Or.inr ha
        · exact Or.inl (Or.inr ha)) hr

theorem noIdle_flatten (ks : List (List Op)) (h : ∀ k, k ∈ ks → noIdle [] k = true) :
    noIdle [] ks.flatten = true := by
  induction ks with
  | nil => rfl
  | cons k rest ih =>
    rw [List.flatten_cons, noIdle_append]
    exact ⟨h k List.mem_cons_self, noIdle_mono _ _ _
      (ih fun q hq => h q (List.mem_cons_of_mem _ hq)) fun _ h => by cases h⟩

/-- The parts of a block without idle deletes have none: a delete is in
the part of an add before it that meets it on a node. -/
theorem partsFrom_noIdle (cur xs : List Op) (h : noIdle [] (cur ++ xs) = true) :
    ∀ p, p ∈ partsFrom cur xs → noIdle [] p = true := by
  induction xs generalizing cur with
  | nil =>
    intro p hp
    simp only [partsFrom] at hp
    split at hp
    · cases hp
    · rw [List.mem_singleton.1 hp]
      simpa using h
  | cons op rest ih =>
    have e : cur ++ op :: rest = (cur ++ [op]) ++ rest := by simp
    rw [e, noIdle_append] at h
    intro p hp
    simp only [partsFrom] at hp
    split at hp
    · rename_i hcut
      rcases List.mem_cons.1 hp with rfl | hp
      · exact h.1
      · refine ih [] (noIdle_apart [] ((cur ++ [op]).filter (!·.delete)) rest
          (by simpa using h.2) ?_) p hp
        exact apart_subset _ _ _ _ hcut (fun x hx => (List.mem_filter.1 hx).1)
          fun _ h => h
    · exact ih (cur ++ [op]) (by rw [noIdle_append]; exact h) p hp

/-! ### The union of the sources for one upatch name -/

/-- The inner loop of `union_by_selectors()`: part `b` against the parts
taken so far, in order. `some true` when one of them equals it, `some
false` when no node meets it with any of them, `none` for a part that
differs from it and shares a node with it. -/
def held (b : List Op) : List (List Op) → Option Bool
  | [] => some false
  | k :: rest =>
    if k = b then some true
    else if apart k b then held b rest
    else none

theorem held_true (b : List Op) (kept : List (List Op))
    (h : held b kept = some true) : b ∈ kept := by
  induction kept with
  | nil => simp [held] at h
  | cons k rest ih =>
    simp only [held] at h
    split at h
    · rename_i hk
      exact hk ▸ List.mem_cons_self
    · split at h
      · exact List.mem_cons_of_mem _ (ih h)
      · cases h

theorem held_false (b : List Op) (kept : List (List Op))
    (h : held b kept = some false) : ∀ k, k ∈ kept → apart k b = true := by
  induction kept with
  | nil => intro k hk; cases hk
  | cons k rest ih =>
    simp only [held] at h
    split at h
    · cases h
    · split at h
      · rename_i ha
        intro x hx
        rcases List.mem_cons.1 hx with rfl | hx
        · exact ha
        · exact ih h x hx
      · cases h

theorem held_none (b : List Op) (kept : List (List Op))
    (h : held b kept = none) :
    ∃ k, k ∈ kept ∧ k ≠ b ∧ ¬apart k b = true := by
  induction kept with
  | nil => simp [held] at h
  | cons k rest ih =>
    simp only [held] at h
    split at h
    · cases h
    · rename_i hne
      split at h
      · obtain ⟨x, hx, hxb, hxa⟩ := ih h
        exact ⟨x, List.mem_cons_of_mem _ hx, hxb, hxa⟩
      · rename_i ha
        exact ⟨k, List.mem_cons_self, hne, ha⟩

/-- The outer loop of `union_by_selectors()`: each part in the order of the
sources, taken unless a part taken before equals it. -/
def unionBlocks (kept : List (List Op)) :
    List (List Op) → Option (List (List Op))
  | [] => some kept
  | b :: rest =>
    match held b kept with
    | none => none
    | some true => unionBlocks kept rest
    | some false => unionBlocks (kept ++ [b]) rest

theorem unionBlocks_some (kept bs out : List (List Op))
    (h : unionBlocks kept bs = some out) (hk : Compatible kept) :
    Compatible out ∧ ∀ x, x ∈ out ↔ x ∈ kept ∨ x ∈ bs := by
  induction bs generalizing kept with
  | nil =>
    simp only [unionBlocks, Option.some.injEq] at h
    subst h
    exact ⟨hk, fun x => by simp⟩
  | cons b rest ih =>
    simp only [unionBlocks] at h
    cases hh : held b kept with
    | none => simp [hh] at h
    | some twice =>
      cases twice with
      | true =>
        simp only [hh] at h
        obtain ⟨hc, hm⟩ := ih kept h hk
        refine ⟨hc, fun x => ?_⟩
        rw [hm x]
        constructor
        · rintro (hx | hx)
          · exact Or.inl hx
          · exact Or.inr (List.mem_cons_of_mem _ hx)
        · rintro (hx | hx)
          · exact Or.inl hx
          · rcases List.mem_cons.1 hx with rfl | hx
            · exact Or.inl (held_true _ kept hh)
            · exact Or.inr hx
      | false =>
        simp only [hh] at h
        have hf := held_false b kept hh
        have hk' : Compatible (kept ++ [b]) := by
          intro x hx y hy
          rcases List.mem_append.1 hx with hx | hx
          · rcases List.mem_append.1 hy with hy | hy
            · exact hk x hx y hy
            · rw [List.mem_singleton.1 hy]
              exact Or.inr (hf x hx)
          · rw [List.mem_singleton.1 hx]
            rcases List.mem_append.1 hy with hy | hy
            · exact Or.inr (by rw [apart_comm]; exact hf y hy)
            · rw [List.mem_singleton.1 hy]
              exact Or.inl rfl
        obtain ⟨hc, hm⟩ := ih (kept ++ [b]) h hk'
        refine ⟨hc, fun x => ?_⟩
        rw [hm x]
        rw [List.mem_append, List.mem_singleton, List.mem_cons]
        exact or_assoc

theorem unionBlocks_none (kept bs : List (List Op))
    (h : unionBlocks kept bs = none) : ¬Compatible (kept ++ bs) := by
  induction bs generalizing kept with
  | nil => simp [unionBlocks] at h
  | cons b rest ih =>
    simp only [unionBlocks] at h
    intro hc
    cases hh : held b kept with
    | none =>
      obtain ⟨k, hk, hne, ha⟩ := held_none b kept hh
      rcases hc k (List.mem_append_left _ hk) b
        (List.mem_append_right _ List.mem_cons_self) with he | he
      · exact hne he
      · exact ha he
    | some twice =>
      cases twice with
      | true =>
        simp only [hh] at h
        refine ih kept h fun x hx y hy => hc x ?_ y ?_
        · rcases List.mem_append.1 hx with hx | hx
          · exact List.mem_append_left _ hx
          · exact List.mem_append_right _ (List.mem_cons_of_mem _ hx)
        · rcases List.mem_append.1 hy with hy | hy
          · exact List.mem_append_left _ hy
          · exact List.mem_append_right _ (List.mem_cons_of_mem _ hy)
      | false =>
        simp only [hh] at h
        refine ih (kept ++ [b]) h ?_
        rw [List.append_assoc]
        exact hc

/-- The parts of the sources have a union exactly when any two of them
are the same or met by no node together. -/
theorem unionBlocks_defined (bs : List (List Op)) :
    (∃ out, unionBlocks [] bs = some out) ↔ Compatible bs := by
  have hnil : Compatible [] := fun x hx => by cases hx
  constructor
  · rintro ⟨out, h⟩
    obtain ⟨hc, hm⟩ := unionBlocks_some [] bs out h hnil
    exact fun x hx y hy =>
      hc x ((hm x).2 (Or.inr hx)) y ((hm y).2 (Or.inr hy))
  · intro hc
    cases h : unionBlocks [] bs with
    | some out => exact ⟨out, rfl⟩
    | none => exact absurd (by simpa using hc) (unionBlocks_none [] bs h)

theorem last_flatten (n : Node) (id : Str) (bs : List (List Op)) (o : Op)
    (h : last n id bs.flatten = some o) :
    ∃ b, b ∈ bs ∧ last n id b = some o := by
  induction bs with
  | nil => simp [last] at h
  | cons b rest ih =>
    rw [List.flatten_cons] at h
    cases hr : last n id rest.flatten with
    | some o' =>
      rw [last_append_some n id b _ o' hr] at h
      obtain ⟨x, hx, hl⟩ := ih (hr.trans h)
      exact ⟨x, List.mem_cons_of_mem _ hx, hl⟩
    | none =>
      rw [last_append_none n id b _ hr] at h
      exact ⟨b, List.mem_cons_self, h⟩

/-- The one part of compatible parts that reaches a node decides what
the node holds of all of them. -/
theorem last_flatten_of (n : Node) (id : Str) (bs : List (List Op))
    (b : List Op) (o : Op) (hc : Compatible bs) (hb : b ∈ bs)
    (h : last n id b = some o) : last n id bs.flatten = some o := by
  cases hf : last n id bs.flatten with
  | none =>
    have ⟨ho, hr⟩ := last_some n id b o h
    have := (last_none_iff n id _).1 hf o (List.mem_flatten.2 ⟨b, hb, ho⟩)
    rw [hr] at this
    cases this
  | some o' =>
    obtain ⟨b', hb', h'⟩ := last_flatten n id bs o' hf
    rcases hc b hb b' hb' with he | ha
    · rw [← he, h] at h'
      exact h'.symm
    · exact (apart_last n id b b' o o' ha h h').elim

theorem unionBlocks_apart (kept bs out : List (List Op))
    (h : unionBlocks kept bs = some out) (hk : Apart kept) : Apart out := by
  induction bs generalizing kept with
  | nil =>
    simp only [unionBlocks, Option.some.injEq] at h
    exact h ▸ hk
  | cons b rest ih =>
    simp only [unionBlocks] at h
    cases hh : held b kept with
    | none => simp [hh] at h
    | some twice =>
      cases twice with
      | true =>
        simp only [hh] at h
        exact ih kept h hk
      | false =>
        simp only [hh] at h
        exact ih _ h (apart_snoc kept b hk (held_false b kept hh))

/-- The parts the sources hold of one name, in the order of the
sources. -/
def units (id : Str) (ss : List Tree) : List (List Op) :=
  ss.flatMap (fun s => parts (dropIdle [] (block id s.ops)))

theorem mem_units (id : Str) (ss : List Tree) (p : List Op) :
    p ∈ units id ss ↔
      ∃ s, s ∈ ss ∧ p ∈ parts (dropIdle [] (block id s.ops)) := by
  simp [units]

/-- `union_by_selectors()`: what a merged tree holds of one upatch name, the
parts taken one after the other, or nothing, a refusal. -/
def unionOfName (id : Str) (ss : List Tree) : Option (List Op) :=
  (unionBlocks [] (units id ss)).map List.flatten

theorem unionOfName_some (id : Str) (ss : List Tree) (u : List Op)
    (h : unionOfName id ss = some u) :
    ∃ out, u = out.flatten ∧ Compatible out ∧ Apart out ∧
      ∀ x, x ∈ out ↔ x ∈ units id ss := by
  unfold unionOfName at h
  cases hb : unionBlocks [] (units id ss) with
  | none => simp [hb] at h
  | some out =>
    simp only [hb, Option.map_some, Option.some.injEq] at h
    obtain ⟨hc, hm⟩ := unionBlocks_some [] _ out hb (fun x hx => by cases hx)
    exact ⟨out, h.symm, hc, unionBlocks_apart [] _ out hb trivial,
      fun x => by simpa using hm x⟩

theorem compatible_units (id : Str) (ss : List Tree) :
    Compatible (units id ss) ↔
      ∀ a, a ∈ ss → ∀ b, b ∈ ss →
        ∀ p, p ∈ parts (dropIdle [] (block id a.ops)) →
          ∀ q, q ∈ parts (dropIdle [] (block id b.ops)) →
            p = q ∨ apart p q = true := by
  constructor
  · exact fun hc a ha b hb p hp q hq =>
      hc p ((mem_units id ss p).2 ⟨a, ha, hp⟩) q
        ((mem_units id ss q).2 ⟨b, hb, hq⟩)
  · intro h x hx y hy
    obtain ⟨a, ha, hp⟩ := (mem_units id ss x).1 hx
    obtain ⟨b, hb, hq⟩ := (mem_units id ss y).1 hy
    exact h a ha b hb x hp y hq

theorem unionOfName_defined (id : Str) (ss : List Tree) :
    (∃ u, unionOfName id ss = some u) ↔ Compatible (units id ss) := by
  rw [← unionBlocks_defined]
  unfold unionOfName
  cases unionBlocks [] (units id ss) <;> simp

/-- An operation of a part of a block is of the block. -/
theorem mem_of_mem_parts (b p : List Op) (o : Op) (hp : p ∈ parts b)
    (ho : o ∈ p) : o ∈ b := by
  have : o ∈ (parts b).flatten := List.mem_flatten.2 ⟨p, hp, ho⟩
  rwa [flatten_parts] at this

/-- An operation of the union of a name is of that name. -/
theorem unionOfName_id (id : Str) (ss : List Tree) (u : List Op) (o : Op)
    (h : unionOfName id ss = some u) (ho : o ∈ u) : o.id = id := by
  obtain ⟨out, rfl, _, _, hm⟩ := unionOfName_some id ss u h
  obtain ⟨b, hb, hob⟩ := List.mem_flatten.1 ho
  obtain ⟨s, _, hp⟩ := (mem_units id ss b).1 ((hm b).1 hb)
  simpa [block] using
    (List.mem_filter.1 (dropIdle_subset _ _ o (mem_of_mem_parts _ b o hp hob))).2

/-- The operation of a name that reaches a node last in the union is
the one that reaches it last in a source's block, without its idle
deletes. -/
theorem last_unionOfName (n : Node) (id : Str) (ss : List Tree)
    (u : List Op) (o : Op) (h : unionOfName id ss = some u) :
    last n id u = some o ↔
      ∃ s, s ∈ ss ∧ last n id (dropIdle [] (block id s.ops)) = some o := by
  obtain ⟨out, rfl, hc, _, hm⟩ := unionOfName_some id ss u h
  constructor
  · intro hl
    obtain ⟨b, hb, hlb⟩ := last_flatten n id out o hl
    obtain ⟨s, hs, hp⟩ := (mem_units id ss b).1 ((hm b).1 hb)
    refine ⟨s, hs, ?_⟩
    have := last_flatten_of n id _ b o (compatible_parts _) hp hlb
    rwa [flatten_parts] at this
  · rintro ⟨s, hs, hl⟩
    have hlb : last n id (parts (dropIdle [] (block id s.ops))).flatten =
        some o := by
      rw [flatten_parts]; exact hl
    obtain ⟨b, hb, hlb⟩ := last_flatten n id _ o hlb
    exact last_flatten_of n id out b o hc
      ((hm b).2 ((mem_units id ss b).2 ⟨s, hs, hb⟩)) hlb

/-! ### The union of trees -/

/-- The names of a list, each once. -/
def uniq : List Str → List Str
  | [] => []
  | x :: rest => if x ∈ uniq rest then uniq rest else x :: uniq rest

theorem mem_uniq (ids : List Str) (id : Str) : id ∈ uniq ids ↔ id ∈ ids := by
  induction ids generalizing id with
  | nil => rfl
  | cons x rest ih =>
    simp only [uniq]
    split
    · rename_i hx
      rw [ih, List.mem_cons]
      exact ⟨Or.inr, fun h => h.elim (fun e => e ▸ (ih x).1 hx) fun h => h⟩
    · rw [List.mem_cons, List.mem_cons, ih]

theorem nodup_uniq (ids : List Str) : (uniq ids).Nodup := by
  induction ids with
  | nil => exact List.nodup_nil
  | cons x rest ih =>
    simp only [uniq]
    split
    · exact ih
    · rename_i hx
      exact List.nodup_cons.2 ⟨hx, ih⟩

/-- The upatch names the sources hold, each once. -/
def names (ss : List Tree) : List Str :=
  uniq (ss.flatMap (fun s => s.ops.map (fun op => op.id)))

theorem mem_names (ss : List Tree) (id : Str) :
    id ∈ names ss ↔ ∃ s, s ∈ ss ∧ ∃ op, op ∈ s.ops ∧ op.id = id := by
  simp [names, mem_uniq]

/-- `union_of_sources()`: the union of each name, one name after the
other. -/
def unionNames (ss : List Tree) : List Str → Option (List Op)
  | [] => some []
  | id :: rest =>
    match unionOfName id ss, unionNames ss rest with
    | some u, some v => some (u ++ v)
    | _, _ => none

/-- `Tree.union ss`: the tree that holds what the sources hold, or
nothing, a refusal. -/
def Tree.union (ss : List Tree) : Option Tree :=
  (unionNames ss (names ss)).map Tree.mk

theorem unionNames_cons (ss : List Tree) (id : Str) (rest : List Str)
    (w : List Op) (h : unionNames ss (id :: rest) = some w) :
    ∃ u v, unionOfName id ss = some u ∧ unionNames ss rest = some v ∧
      w = u ++ v := by
  simp only [unionNames] at h
  cases hu : unionOfName id ss with
  | none => simp [hu] at h
  | some u =>
    cases hv : unionNames ss rest with
    | none => simp [hu, hv] at h
    | some v =>
      simp only [hu, hv, Option.some.injEq] at h
      exact ⟨u, v, rfl, rfl, h.symm⟩

theorem unionNames_defined (ss : List Tree) (ids : List Str) :
    (∃ w, unionNames ss ids = some w) ↔
      ∀ id, id ∈ ids → ∃ u, unionOfName id ss = some u := by
  induction ids with
  | nil => simp [unionNames]
  | cons id rest ih =>
    constructor
    · rintro ⟨w, h⟩ x hx
      obtain ⟨u, v, hu, hv, _⟩ := unionNames_cons ss id rest w h
      rcases List.mem_cons.1 hx with rfl | hx
      · exact ⟨u, hu⟩
      · exact ih.1 ⟨v, hv⟩ x hx
    · intro h
      obtain ⟨u, hu⟩ := h id List.mem_cons_self
      obtain ⟨v, hv⟩ := ih.2 fun x hx => h x (List.mem_cons_of_mem _ hx)
      exact ⟨u ++ v, by simp [unionNames, hu, hv]⟩

theorem unionNames_last (n : Node) (id : Str) (ss : List Tree)
    (ids : List Str) (w : List Op) (o : Op)
    (h : unionNames ss ids = some w) (hl : last n id w = some o) :
    ∃ u, unionOfName id ss = some u ∧ last n id u = some o := by
  induction ids generalizing w with
  | nil =>
    simp only [unionNames, Option.some.injEq] at h
    subst h
    simp [last] at hl
  | cons x rest ih =>
    obtain ⟨u, v, hu, hv, rfl⟩ := unionNames_cons ss x rest w h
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
      have hx : x = id := (unionOfName_id x ss u o hu ho).symm.trans hid
      exact ⟨u, hx ▸ hu, hl⟩

theorem unionNames_last_of (n : Node) (id : Str) (ss : List Tree)
    (ids : List Str) (w u : List Op) (o : Op)
    (h : unionNames ss ids = some w) (hid : id ∈ ids)
    (hu : unionOfName id ss = some u) (hl : last n id u = some o) :
    last n id w = some o := by
  induction ids generalizing w with
  | nil => cases hid
  | cons x rest ih =>
    obtain ⟨u', v, hu', hv, rfl⟩ := unionNames_cons ss x rest w h
    cases hr : last n id v with
    | some o' =>
      obtain ⟨u'', hu'', hl''⟩ := unionNames_last n id ss rest v o' hv hr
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

theorem union_ops (ss : List Tree) (u : Tree) (h : Tree.union ss = some u) :
    unionNames ss (names ss) = some u.ops := by
  unfold Tree.union at h
  cases hw : unionNames ss (names ss) with
  | none => simp [hw] at h
  | some w =>
    simp only [hw, Option.map_some, Option.some.injEq] at h
    rw [← h]

/-- The operation of a upatch that reaches a node last in a union is the
one that reaches it last in a source's block, without its idle
deletes. -/
theorem last_union (n : Node) (id : Str) (ss : List Tree) (u : Tree)
    (o : Op) (h : Tree.union ss = some u) :
    last n id u.ops = some o ↔
      ∃ s, s ∈ ss ∧ last n id (dropIdle [] (block id s.ops)) = some o := by
  have hw := union_ops ss u h
  constructor
  · intro hl
    obtain ⟨w, hu, hlw⟩ := unionNames_last n id ss _ _ o hw hl
    exact (last_unionOfName n id ss w o hu).1 hlw
  · rintro ⟨s, hs, hl⟩
    have ⟨ho', hreach⟩ := last_some n id _ o hl
    have ho : o ∈ s.ops :=
      (List.mem_filter.1 (dropIdle_subset _ _ o ho')).1
    have hid : o.id = id := by
      simp only [reaches, Bool.and_eq_true, beq_iff_eq] at hreach
      exact hreach.1
    have hn : id ∈ names ss := (mem_names ss id).2 ⟨s, hs, o, ho, hid⟩
    obtain ⟨w, hu⟩ := (unionNames_defined ss _).1 ⟨_, hw⟩ id hn
    exact unionNames_last_of n id ss _ _ w o hw hn hu
      ((last_unionOfName n id ss w o hu).2 ⟨s, hs, hl⟩)

theorem union_defined_units (ss : List Tree) :
    (∃ u, Tree.union ss = some u) ↔ ∀ id, Compatible (units id ss) := by
  have hmap : (∃ u, Tree.union ss = some u) ↔
      ∃ w, unionNames ss (names ss) = some w := by
    unfold Tree.union
    cases unionNames ss (names ss) <;> simp
  rw [hmap, unionNames_defined]
  constructor
  · intro h id
    by_cases hn : id ∈ names ss
    · exact (unionOfName_defined id ss).1 (h id hn)
    · intro x hx
      obtain ⟨s, hs, hp⟩ := (mem_units id ss x).1 hx
      have hb : block id s.ops = [] := by
        simp only [block, List.filter_eq_nil_iff, beq_iff_eq]
        exact fun op hop he => hn ((mem_names ss id).2 ⟨s, hs, op, hop, he⟩)
      rw [hb] at hp
      simp [dropIdle, parts, partsFrom] at hp
  · exact fun h id _ => (unionOfName_defined id ss).2 (h id)

/-- Defined exactly when: the sources have a union when, of each upatch
name, any two parts they hold are the same or met by no node
together. -/
theorem union_defined_iff (ss : List Tree) :
    (∃ u, Tree.union ss = some u) ↔
      ∀ a, a ∈ ss → ∀ b, b ∈ ss → ∀ id,
        ∀ p, p ∈ parts (dropIdle [] (block id a.ops)) →
          ∀ q, q ∈ parts (dropIdle [] (block id b.ops)) →
            p = q ∨ apart p q = true := by
  rw [union_defined_units]
  exact ⟨fun h a ha b hb id => (compatible_units id ss).1 (h id) a ha b hb,
    fun h id => (compatible_units id ss).2 fun a ha b hb => h a ha b hb id⟩

theorem on_dropIdle (s : Tree) (n : Node) (id : Str) :
    s.on n id = holds n id (dropIdle [] (block id s.ops)) := by
  rw [holds_dropIdle, Tree.on, holds, holds, last_block]

/-- A union holds on a node what its sources hold there. -/
theorem union_on (ss : List Tree) (u : Tree) (n : Node) (id p : Str)
    (h : Tree.union ss = some u) :
    u.on n id = some p ↔ ∃ s, s ∈ ss ∧ s.on n id = some p := by
  constructor
  · intro hp
    unfold Tree.on holds at hp
    cases hl : last n id u.ops with
    | none => rw [hl] at hp; cases hp
    | some o =>
      obtain ⟨s, hs, hls⟩ := (last_union n id ss u o h).1 hl
      refine ⟨s, hs, ?_⟩
      rw [on_dropIdle, holds, hls, ← hl]
      exact hp
  · rintro ⟨s, hs, hp⟩
    rw [on_dropIdle, holds] at hp
    cases hl : last n id (dropIdle [] (block id s.ops)) with
    | none => rw [hl] at hp; cases hp
    | some o =>
      unfold Tree.on holds
      rw [(last_union n id ss u o h).2 ⟨s, hs, hl⟩, ← hl]
      exact hp

/-- Sources with a union agree: two that load a upatch on a node load
the same payload. -/
theorem union_agree (ss : List Tree) (u a b : Tree) (n : Node)
    (id p q : Str) (h : Tree.union ss = some u) (ha : a ∈ ss) (hb : b ∈ ss)
    (hp : a.on n id = some p) (hq : b.on n id = some q) : p = q := by
  have h1 := (union_on ss u n id p h).2 ⟨a, ha, hp⟩
  have h2 := (union_on ss u n id q h).2 ⟨b, hb, hq⟩
  rw [h1] at h2
  exact Option.some.inj h2

/-- Two unions load the same when their sources load the same payloads
between them. -/
theorem union_equiv (ss ss' : List Tree) (u v : Tree)
    (hu : Tree.union ss = some u) (hv : Tree.union ss' = some v)
    (h : ∀ n id p, (∃ s, s ∈ ss ∧ s.on n id = some p) ↔
      ∃ s, s ∈ ss' ∧ s.on n id = some p) : u ≈ v := by
  rw [equiv_iff]
  intro n id
  have key : ∀ p, u.on n id = some p ↔ v.on n id = some p := fun p => by
    rw [union_on ss u n id p hu, union_on ss' v n id p hv]
    exact h n id p
  cases hx : u.on n id with
  | some p => exact ((key p).1 hx).symm
  | none =>
    cases hy : v.on n id with
    | none => rfl
    | some q => rw [(key q).2 hy] at hx; cases hx

/-- A union is refused or made by which trees its sources are, not by
their order or by how often one is named. -/
theorem union_defined_of_mem (ss ss' : List Tree)
    (h : ∀ s, s ∈ ss ↔ s ∈ ss') :
    (∃ u, Tree.union ss = some u) ↔ ∃ v, Tree.union ss' = some v := by
  rw [union_defined_iff, union_defined_iff]
  exact ⟨fun hc a ha b hb => hc a ((h a).2 ha) b ((h b).2 hb),
    fun hc a ha b hb => hc a ((h a).1 ha) b ((h b).1 hb)⟩

theorem union_equiv_of_mem (ss ss' : List Tree) (u v : Tree)
    (hu : Tree.union ss = some u) (hv : Tree.union ss' = some v)
    (h : ∀ s, s ∈ ss ↔ s ∈ ss') : u ≈ v :=
  union_equiv ss ss' u v hu hv fun _ _ _ =>
    ⟨fun ⟨s, hs, hp⟩ => ⟨s, (h s).1 hs, hp⟩,
      fun ⟨s, hs, hp⟩ => ⟨s, (h s).2 hs, hp⟩⟩

/-! ### The laws of the union -/

/-- The sources in any order are refused or made alike. -/
theorem union_perm_defined (ss ss' : List Tree) (h : ss.Perm ss') :
    (∃ u, Tree.union ss = some u) ↔ ∃ v, Tree.union ss' = some v :=
  union_defined_of_mem ss ss' fun _ => h.mem_iff

/-- The sources in any order load the same on every node. -/
theorem union_perm (ss ss' : List Tree) (u v : Tree) (h : ss.Perm ss')
    (hu : Tree.union ss = some u) (hv : Tree.union ss' = some v) : u ≈ v :=
  union_equiv_of_mem ss ss' u v hu hv fun _ => h.mem_iff

/-- `Tree.union [a, b]` is refused or made as `Tree.union [b, a]` is. -/
theorem union_comm_defined (a b : Tree) :
    (∃ u, Tree.union [a, b] = some u) ↔ ∃ v, Tree.union [b, a] = some v :=
  union_perm_defined _ _ (List.Perm.swap b a [])

/-- `Tree.union [a, b] ≈ Tree.union [b, a]`. -/
theorem union_comm (a b u v : Tree) (hu : Tree.union [a, b] = some u)
    (hv : Tree.union [b, a] = some v) : u ≈ v :=
  union_perm _ _ u v (List.Perm.swap b a []) hu hv

/-- One tree always has a union. -/
theorem union_one_defined (t : Tree) : ∃ u, Tree.union [t] = some u := by
  rw [union_defined_iff]
  intro a ha b hb id p hp q hq
  rw [List.mem_singleton.1 ha] at hp
  rw [List.mem_singleton.1 hb] at hq
  exact compatible_parts _ p hp q hq

/-- `Tree.union [t] ≈ t`. -/
theorem union_one (t u : Tree) (h : Tree.union [t] = some u) : u ≈ t := by
  rw [equiv_iff]
  intro n id
  have key : ∀ p, u.on n id = some p ↔ t.on n id = some p := fun p => by
    rw [union_on [t] u n id p h]
    exact ⟨fun ⟨s, hs, hp⟩ => List.mem_singleton.1 hs ▸ hp,
      fun hp => ⟨t, List.mem_singleton_self t, hp⟩⟩
  cases hx : u.on n id with
  | some p => exact ((key p).1 hx).symm
  | none =>
    cases hy : t.on n id with
    | none => rfl
    | some q => rw [(key q).2 hy] at hx; cases hx

/-- `Tree.union [a, a] ≈ Tree.union [a]`. -/
theorem union_idem (a u v : Tree) (hu : Tree.union [a, a] = some u)
    (hv : Tree.union [a] = some v) : u ≈ v :=
  union_equiv_of_mem _ _ u v hu hv fun s => by simp

/-- `a ≈ a' → Tree.union [a, b] ≈ Tree.union [a', b]`. -/
theorem union_congr (a a' b u v : Tree) (h : a ≈ a')
    (hu : Tree.union [a, b] = some u) (hv : Tree.union [a', b] = some v) :
    u ≈ v := by
  have h := (equiv_iff a a').1 h
  refine union_equiv _ _ u v hu hv fun n id p => ?_
  simp only [List.mem_cons, List.not_mem_nil, or_false, exists_eq_or_imp,
    exists_eq_left, h n id]

/-- A union of the sources' snapshots holds on a node what the sources'
whole logs give it. -/
theorem union_min_on (ss : List Tree) (u : Tree) (n : Node) (id p : Str)
    (h : Tree.union (ss.map Tree.min) = some u) :
    u.on n id = some p ↔ ∃ s, s ∈ ss ∧ s.on n id = some p := by
  rw [union_on _ u n id p h]
  constructor
  · rintro ⟨s, hs, hp⟩
    obtain ⟨t, ht, rfl⟩ := List.mem_map.1 hs
    exact ⟨t, ht, by rw [← (equiv_iff _ _).1 (min_equiv t) n id]; exact hp⟩
  · rintro ⟨s, hs, hp⟩
    exact ⟨s.min, List.mem_map.2 ⟨s, hs, rfl⟩,
      by rw [(equiv_iff _ _).1 (min_equiv s) n id]; exact hp⟩

/-- `Tree.union [a, b] ≈ Tree.union [min a, min b]`, for any number of
sources. -/
theorem union_min (ss : List Tree) (u v : Tree)
    (hu : Tree.union ss = some u)
    (hv : Tree.union (ss.map Tree.min) = some v) : u ≈ v := by
  rw [equiv_iff]
  intro n id
  have key : ∀ p, u.on n id = some p ↔ v.on n id = some p := fun p => by
    rw [union_on ss u n id p hu, union_min_on ss v n id p hv]
  cases hx : u.on n id with
  | some p => exact ((key p).1 hx).symm
  | none =>
    cases hy : v.on n id with
    | none => rfl
    | some q => rw [(key q).2 hy] at hx; cases hx

/-! ### A union as a source -/

theorem block_of_id (id : Str) (u : List Op)
    (h : ∀ o, o ∈ u → o.id = id) : block id u = u := by
  simp only [block, List.filter_eq_self, beq_iff_eq]
  exact h

theorem block_of_other (id x : Str) (u : List Op) (hx : x ≠ id)
    (h : ∀ o, o ∈ u → o.id = x) : block id u = [] := by
  simp only [block, List.filter_eq_nil_iff, beq_iff_eq]
  exact fun o ho he => hx ((h o ho).symm.trans he)

theorem block_unionNames_other (id : Str) (ss : List Tree)
    (ids : List Str) (w : List Op) (h : unionNames ss ids = some w)
    (hid : id ∉ ids) : block id w = [] := by
  induction ids generalizing w with
  | nil =>
    simp only [unionNames, Option.some.injEq] at h
    subst h
    rfl
  | cons x rest ih =>
    obtain ⟨u, v, hu, hv, rfl⟩ := unionNames_cons ss x rest w h
    have hx : x ≠ id := fun e => hid (e ▸ List.mem_cons_self)
    have hb : block id (u ++ v) = block id u ++ block id v := by
      simp [block]
    rw [hb, block_of_other id x u hx fun o ho => unionOfName_id x ss u o hu ho,
      ih v hv fun hm => hid (List.mem_cons_of_mem _ hm)]
    rfl

/-- What a union holds of a name is the union of that name. -/
theorem block_unionNames (id : Str) (ss : List Tree) (ids : List Str)
    (w u : List Op) (h : unionNames ss ids = some w) (hn : ids.Nodup)
    (hid : id ∈ ids) (hu : unionOfName id ss = some u) : block id w = u := by
  induction ids generalizing w with
  | nil => cases hid
  | cons x rest ih =>
    obtain ⟨u', v, hu', hv, rfl⟩ := unionNames_cons ss x rest w h
    have hb : block id (u' ++ v) = block id u' ++ block id v := by
      simp [block]
    rw [hb]
    by_cases hx : x = id
    · subst hx
      rw [hu] at hu'
      cases hu'
      rw [block_of_id x u fun o ho => unionOfName_id x ss u o hu ho,
        block_unionNames_other x ss rest v hv (List.nodup_cons.1 hn).1,
        List.append_nil]
    · have hr : id ∈ rest := by
        rcases List.mem_cons.1 hid with e | e
        · exact absurd e.symm hx
        · exact e
      rw [block_of_other id x u' hx fun o ho => unionOfName_id x ss u' o hu' ho,
        ih v hv (List.nodup_cons.1 hn).2 hr, List.nil_append]

/-- The parts of a union are the parts of its sources. -/
theorem parts_union (id : Str) (ss : List Tree) (m : Tree)
    (h : Tree.union ss = some m) (p : List Op) :
    p ∈ parts (dropIdle [] (block id m.ops)) ↔ p ∈ units id ss := by
  have hw := union_ops ss m h
  by_cases hn : id ∈ names ss
  · obtain ⟨u, hu⟩ := (unionNames_defined ss _).1 ⟨_, hw⟩ id hn
    obtain ⟨out, rfl, _, ha, hm⟩ := unionOfName_some id ss u hu
    have hk : ∀ k, k ∈ out → noIdle [] k = true := fun k hk => by
      obtain ⟨s, _, hp⟩ := (mem_units id ss k).1 ((hm k).1 hk)
      exact partsFrom_noIdle [] _ (noIdle_dropIdle [] _) k hp
    rw [block_unionNames id ss _ _ _ hw (nodup_uniq _) hn hu,
      dropIdle_of_noIdle [] _ (noIdle_flatten out hk),
      parts_flatten out (fun k hk => by
        obtain ⟨s, _, hp⟩ := (mem_units id ss k).1 ((hm k).1 hk)
        exact parts_uncut _ k hp) ha]
    exact hm p
  · rw [block_unionNames_other id ss _ _ hw hn]
    constructor
    · intro hp; simp [dropIdle, parts, partsFrom] at hp
    · intro hp
      obtain ⟨s, hs, hp⟩ := (mem_units id ss p).1 hp
      have hb : block id s.ops = [] := by
        simp only [block, List.filter_eq_nil_iff, beq_iff_eq]
        exact fun op hop he => hn ((mem_names ss id).2 ⟨s, hs, op, hop, he⟩)
      rw [hb] at hp
      simp [dropIdle, parts, partsFrom] at hp

theorem units_union (id : Str) (ss rest : List Tree) (m : Tree)
    (h : Tree.union ss = some m) (p : List Op) :
    p ∈ units id (m :: rest) ↔ p ∈ units id (ss ++ rest) := by
  simp only [mem_units, List.mem_cons, List.mem_append, exists_eq_or_imp,
    parts_union id ss m h p]
  exact ⟨fun h => h.elim (fun ⟨s, hs, hp⟩ => ⟨s, Or.inl hs, hp⟩)
      fun ⟨s, hs, hp⟩ => ⟨s, Or.inr hs, hp⟩,
    fun ⟨s, hs, hp⟩ => hs.elim (fun hs => Or.inl ⟨s, hs, hp⟩)
      fun hs => Or.inr ⟨s, hs, hp⟩⟩

/-- A union named as a source is refused or made as its own sources in
its place are. -/
theorem union_flat_defined (ss rest : List Tree) (m : Tree)
    (h : Tree.union ss = some m) :
    (∃ u, Tree.union (m :: rest) = some u) ↔
      ∃ v, Tree.union (ss ++ rest) = some v := by
  rw [union_defined_units, union_defined_units]
  refine forall_congr' fun id => ?_
  have hm := units_union id ss rest m h
  exact ⟨fun hc x hx y hy => hc x ((hm x).2 hx) y ((hm y).2 hy),
    fun hc x hx y hy => hc x ((hm x).1 hx) y ((hm y).1 hy)⟩

/-- A union named as a source loads what its own sources in its place
load. -/
theorem union_flat (ss rest : List Tree) (m u v : Tree)
    (h : Tree.union ss = some m) (hu : Tree.union (m :: rest) = some u)
    (hv : Tree.union (ss ++ rest) = some v) : u ≈ v := by
  refine union_equiv _ _ u v hu hv fun n id p => ?_
  simp only [List.mem_cons, List.mem_append, exists_eq_or_imp,
    union_on ss m n id p h]
  exact ⟨fun h => h.elim (fun ⟨s, hs, hp⟩ => ⟨s, Or.inl hs, hp⟩)
      fun ⟨s, hs, hp⟩ => ⟨s, Or.inr hs, hp⟩,
    fun ⟨s, hs, hp⟩ => hs.elim (fun hs => Or.inl ⟨s, hs, hp⟩)
      fun hs => Or.inr ⟨s, hs, hp⟩⟩

/-- `Tree.union [Tree.union [a, b], c]` is refused or made as
`Tree.union [a, b, c]` is. -/
theorem union_assoc_defined (a b c m : Tree)
    (hm : Tree.union [a, b] = some m) :
    (∃ u, Tree.union [m, c] = some u) ↔
      ∃ v, Tree.union [a, b, c] = some v :=
  union_flat_defined [a, b] [c] m hm

/-- `Tree.union [Tree.union [a, b], c] ≈ Tree.union [a, b, c]`. -/
theorem union_assoc (a b c m u v : Tree) (hm : Tree.union [a, b] = some m)
    (hu : Tree.union [m, c] = some u) (hv : Tree.union [a, b, c] = some v) :
    u ≈ v :=
  union_flat [a, b] [c] m u v hm hu hv

/-! ### What the rule takes and what it refuses -/

/-- An add of upatch 0 for the machines of one architecture. -/
def addFor (payload arch : Nat) : Op :=
  ⟨false, [0], [payload], ⟨[], [], [[arch]], [], []⟩⟩

/-- A source that holds one of the two parts another holds has a union
with it, the two parts. -/
theorem union_shared_part :
    Tree.union [⟨[addFor 1 1, addFor 2 2]⟩, ⟨[addFor 1 1]⟩] =
      some ⟨[addFor 1 1, addFor 2 2]⟩ := by
  decide

/-- A part is taken whole: an add with a delete that takes it from some
nodes is one part, and a source that holds the add alone has no union
with it. -/
theorem union_part_whole :
    Tree.union [⟨[⟨false, [0], [1], ⟨[], [], [], [], []⟩⟩,
        ⟨true, [0], [], ⟨[], [], [[1]], [], []⟩⟩]⟩,
      ⟨[⟨false, [0], [1], ⟨[], [], [], [], []⟩⟩]⟩] = none := by
  decide

/-- Without the refusal the order of the sources would count: of two
adds of one upatch that reach the same node, the node holds the payload
of the one that comes last. -/
theorem refusal_needed :
    ∃ a b n, Tree.union [a, b] = none ∧
      (Tree.mk (a.ops ++ b.ops)).on n [0] ≠
        (Tree.mk (b.ops ++ a.ops)).on n [0] :=
  ⟨⟨[⟨false, [0], [1], ⟨[], [], [], [], []⟩⟩]⟩,
    ⟨[⟨false, [0], [2], ⟨[], [], [], [], []⟩⟩]⟩,
    ⟨none, none, fun _ => none, []⟩, by decide, by decide⟩

theorem dropIdle_append (adds a b : List Op) :
    dropIdle adds (a ++ b) =
      dropIdle adds a ++ dropIdle (adds ++ a.filter (!·.delete)) b := by
  induction a generalizing adds with
  | nil => simp [dropIdle]
  | cons op rest ih =>
    cases hd : op.delete with
    | true =>
      simp only [List.cons_append, dropIdle, hd, Bool.true_and, ih,
        List.filter_cons, Bool.not_true, Bool.false_eq_true, ite_false, ite_true]
      split <;> rfl
    | false =>
      simp [dropIdle, hd, ih, List.append_assoc]

/-- A delete that no add of its upatch before it meets on a node changes
neither what a source loads nor the union it has with others: it is not
one of the source's units. -/
theorem units_snoc_idle (id : Str) (t : Tree) (d : Op) (hd : d.delete = true)
    (ha : apart ((block id t.ops).filter (!·.delete)) [d] = true) :
    units id [⟨t.ops ++ [d]⟩] = units id [t] := by
  simp only [units, List.flatMap_cons, List.flatMap_nil, List.append_nil]
  have hb : block id (t.ops ++ [d]) = block id t.ops ++ block id [d] := by
    simp [block]
  rw [hb, dropIdle_append]
  by_cases hid : d.id = id
  · have : block id [d] = [d] := by simp [block, hid]
    rw [this]
    simp [dropIdle, hd, ha]
  · have : block id [d] = [] := by simp [block, hid]
    rw [this]
    simp [dropIdle]

/-- A delete of upatch 0 for the machines of one architecture. -/
def deleteFor (payload arch : Nat) : Op :=
  ⟨true, [0], [payload], ⟨[], [], [[arch]], [], []⟩⟩

/-- A source that holds build 1 on architecture 1 and went from build 2
to build 3 on architecture 2. Its snapshot keeps the delete of build 2,
as it keeps the add of build 1 before it. -/
def replaced : Tree :=
  ⟨[addFor 1 1, addFor 2 2, deleteFor 2 2, addFor 3 2]⟩

example : replaced.min.ops = [addFor 1 1, deleteFor 2 2, addFor 3 2] := by
  decide

/-- With a source that holds build 3 on architecture 2, the union of the
snapshots holds what both hold. -/
theorem union_replaced :
    Tree.union [replaced.min, (Tree.mk [addFor 3 2]).min] =
      some ⟨[addFor 1 1, addFor 3 2]⟩ := by
  decide

/-- With the idle delete, the parts of the two snapshots differ on the
nodes of architecture 2, and the two would be refused. -/
theorem union_replaced_needs_dropIdle :
    unionBlocks [] ([replaced.min, (Tree.mk [addFor 3 2]).min].flatMap
      fun s => parts (block [0] s.ops)) = none := by
  decide

end Shirudo.TreeUnion
