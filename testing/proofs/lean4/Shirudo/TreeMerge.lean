-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Shirudo.TreeUnion

/-!
What a merge run appends of one upatch name, and a node that follows
it. `steps` follows `union_steps_of_name()` of
tools/shirudo-build/tree-merge.c: the rest of the union's block when it
starts with the block the merged tree holds, and otherwise a delete of
each add held, the newest first, then the union's block. A delete the
run makes (`unloadOf`) has the selector of the add and, as its
artifact, the add's unload directive, which
`tree_merge_unload_artifact()` of tools/shirudo-build/bpm-publish.c
holds to the add's payload: `dir` gives the directive's payload and
`undoes` the payload a directive unloads. `tree_merge_apply()` appends
every delete a run makes before any copy, which keeps the steps of one
name in their order, and a node holds of a name what that name's
operations leave it.

`take` is one operation of a sync on a node, as `tree_apply_operations()`
of builtin-bpm.c applies it with `upatch_install()` and
`upatch_remove()` of builtin-upatch.c: an add of another payload than
the one the node holds fails with `already_loaded` and a delete whose
directive unloads another payload with `payload_mismatch`, and either
stops the sync; an add of the payload held and a delete where nothing
is held change nothing. `follow` is a sync through a list of
operations, `none` once it stopped.

The theorems show that a node that follows the merged tree and then a
run holds what the union holds (`steps_holds`, `run_holds`), and that a
node that followed the merged tree without stopping never stops at the
run when it would not stop at the union's block (`steps_go`,
`run_go`). A node of the example `heldBuilds` goes through the run
(`newest_first_goes`), and with the deletes from the oldest add to the
newest it stops (`oldest_first_stops`).
-/

namespace Shirudo.TreeMerge

open Shirudo.TreeUnion
open Shirudo.TreeOverlap hiding Op ends

/-- The delete a run makes of an add. -/
def unloadOf (dir : Str → Str) (a : Op) : Op :=
  ⟨true, a.id, dir a.payload, a.selector⟩

/-- The deletes of the adds held, in the order the run appends them. -/
def unloads (dir : Str → Str) (held : List Op) : List Op :=
  (held.filter (!·.delete)).reverse.map (unloadOf dir)

/-- `union_steps_of_name()`: what takes the tree from the block it holds
of one name to the union's block. -/
def steps (dir : Str → Str) (held want : List Op) : List Op :=
  if held.isPrefixOf want then want.drop held.length
  else unloads dir held ++ want

/-- One operation of a sync on a node, `none` once the sync stopped. -/
def take (undoes : Str → Str) (n : Node) (id : Str) :
    Option (Option Str) → Op → Option (Option Str)
  | none, _ => none
  | some held, op =>
    if reaches n id op then
      if op.delete then
        match held with
        | none => some none
        | some p => if undoes op.payload = p then some none else none
      else
        match held with
        | none => some (some op.payload)
        | some p => if p = op.payload then some (some p) else none
    else some held

/-- A sync through the operations. -/
def follow (undoes : Str → Str) (n : Node) (id : Str)
    (st : Option (Option Str)) (ops : List Op) : Option (Option Str) :=
  ops.foldl (take undoes n id) st

theorem follow_append (undoes : Str → Str) (n : Node) (id : Str)
    (st : Option (Option Str)) (a b : List Op) :
    follow undoes n id st (a ++ b) =
      follow undoes n id (follow undoes n id st a) b := by
  simp [follow, List.foldl_append]

theorem follow_none (undoes : Str → Str) (n : Node) (id : Str)
    (ops : List Op) : follow undoes n id none ops = none := by
  induction ops with
  | nil => rfl
  | cons op rest ih => exact ih

theorem take_none (undoes : Str → Str) (n : Node) (id : Str) (op : Op) :
    take undoes n id none op = none := rfl

theorem take_skip (undoes : Str → Str) (n : Node) (id : Str) (op : Op)
    (h : Option Str) (hr : reaches n id op = false) :
    take undoes n id (some h) op = some h := by
  simp [take, hr]

theorem take_delete_none (undoes : Str → Str) (n : Node) (id : Str)
    (op : Op) (hd : op.delete = true) :
    take undoes n id (some none) op = some none := by
  cases hr : reaches n id op <;> simp [take, hr, hd]

theorem take_unload (undoes : Str → Str) (n : Node) (id : Str) (op : Op)
    (p : Str) (hr : reaches n id op = true) (hd : op.delete = true)
    (hu : undoes op.payload = p) :
    take undoes n id (some (some p)) op = some none := by
  simp [take, hr, hd, hu]

/-- An operation that does not stop the sync leaves the node with what
it leaves it. -/
theorem take_some (undoes : Str → Str) (n : Node) (id : Str) (op : Op)
    (h0 h1 : Option Str) (ht : take undoes n id (some h0) op = some h1) :
    step n id h0 op = h1 := by
  unfold take at ht
  unfold step
  cases hr : reaches n id op with
  | false => simpa [hr] using ht
  | true =>
    simp only [hr, ite_true, says] at ht ⊢
    cases hd : op.delete with
    | true =>
      simp only [hd, ite_true] at ht ⊢
      cases h0 with
      | none => simpa using ht
      | some p =>
        simp only at ht
        split at ht
        · simpa using ht
        · cases ht
    | false =>
      simp only [hd, Bool.false_eq_true, ite_false] at ht ⊢
      cases h0 with
      | none => simpa using ht
      | some p =>
        simp only at ht
        split at ht
        · rename_i he
          simp only [Option.some.injEq] at ht
          rw [← ht, he]
        · cases ht

/-- A sync that does not stop leaves the node with what the operations
leave it. -/
theorem follow_some (undoes : Str → Str) (n : Node) (id : Str)
    (ops : List Op) (h0 h : Option Str)
    (hf : follow undoes n id (some h0) ops = some h) :
    ops.foldl (step n id) h0 = h := by
  induction ops generalizing h0 with
  | nil =>
    simp only [follow, List.foldl_nil, Option.some.injEq] at hf
    exact hf
  | cons op rest ih =>
    rw [List.foldl_cons]
    have hc : follow undoes n id (some h0) (op :: rest) =
        follow undoes n id (take undoes n id (some h0) op) rest := rfl
    rw [hc] at hf
    cases ht : take undoes n id (some h0) op with
    | none => rw [ht, follow_none] at hf; cases hf
    | some h1 =>
      rw [ht] at hf
      rw [take_some undoes n id op h0 h1 ht]
      exact ih h1 hf

/-- Deletes alone take a node that holds nothing nowhere. -/
theorem follow_deletes (undoes : Str → Str) (n : Node) (id : Str)
    (ops : List Op) (h : ∀ o, o ∈ ops → o.delete = true) :
    follow undoes n id (some none) ops = some none := by
  induction ops with
  | nil => rfl
  | cons op rest ih =>
    have hc : follow undoes n id (some none) (op :: rest) =
        follow undoes n id (take undoes n id (some none) op) rest := rfl
    rw [hc, take_delete_none undoes n id op (h op List.mem_cons_self)]
    exact ih fun o ho => h o (List.mem_cons_of_mem _ ho)

theorem last_eq_find (n : Node) (id : Str) (ops : List Op) :
    last n id ops = ops.reverse.find? (reaches n id) := by
  induction ops with
  | nil => rfl
  | cons op rest ih =>
    simp only [last, ih, List.reverse_cons, List.find?_append]
    cases rest.reverse.find? (reaches n id) with
    | some o => rfl
    | none =>
      simp only [Option.none_or, List.find?_cons, List.find?_nil]
      cases reaches n id op <;> rfl

theorem reaches_unloadOf (dir : Str → Str) (n : Node) (id : Str) (a : Op) :
    reaches n id (unloadOf dir a) = reaches n id a := rfl

/-- The deletes of a run, the newest add first, take a node from what
the adds leave it to nothing without stopping it: the first to reach
it unloads the add it holds. -/
theorem follow_unloads (dir undoes : Str → Str)
    (hdir : ∀ p, undoes (dir p) = p) (n : Node) (id : Str)
    (held : List Op) :
    follow undoes n id (some (holds n id held)) (unloads dir held) =
      some none := by
  have hall : ∀ o, o ∈ unloads dir held → o.delete = true := by
    intro o ho
    simp only [unloads, List.mem_map] at ho
    obtain ⟨a, _, rfl⟩ := ho
    rfl
  have key : ∀ r : List Op,
      follow undoes n id (some (says (r.find? (reaches n id))))
        ((r.filter (!·.delete)).map (unloadOf dir)) = some none := by
    intro r
    induction r with
    | nil => rfl
    | cons op rest ih =>
      have hrest : ∀ o, o ∈ (rest.filter (!·.delete)).map (unloadOf dir) →
          o.delete = true := by
        intro o ho
        simp only [List.mem_map] at ho
        obtain ⟨a, _, rfl⟩ := ho
        rfl
      cases hr : reaches n id op with
      | false =>
        simp only [List.find?_cons, hr]
        cases hd : op.delete with
        | true => simpa [List.filter_cons, hd] using ih
        | false =>
          simp only [List.filter_cons, hd, Bool.not_false, ite_true,
            List.map_cons]
          have hc : ∀ (st : Option (Option Str)) (xs : List Op),
              follow undoes n id st (unloadOf dir op :: xs) =
                follow undoes n id (take undoes n id st (unloadOf dir op)) xs :=
            fun _ _ => rfl
          rw [hc, take_skip undoes n id _ _ (by rw [reaches_unloadOf, hr])]
          exact ih
      | true =>
        simp only [List.find?_cons, hr, says]
        cases hd : op.delete with
        | true =>
          simp only [hd, ite_true, List.filter_cons, Bool.not_true,
            Bool.false_eq_true, ite_false]
          exact follow_deletes undoes n id _ hrest
        | false =>
          simp only [hd, Bool.false_eq_true, ite_false, List.filter_cons,
            Bool.not_false, ite_true, List.map_cons]
          have hc : ∀ (st : Option (Option Str)) (xs : List Op),
              follow undoes n id st (unloadOf dir op :: xs) =
                follow undoes n id (take undoes n id st (unloadOf dir op)) xs :=
            fun _ _ => rfl
          rw [hc, take_unload undoes n id _ _ (by rw [reaches_unloadOf, hr])
            rfl (hdir op.payload)]
          exact follow_deletes undoes n id _ hrest
  have := key held.reverse
  rw [← last_eq_find, ← holds, List.filter_reverse] at this
  exact this

theorem foldl_deletes (n : Node) (id : Str) (ops : List Op)
    (h : ∀ o, o ∈ ops → o.delete = true) :
    ops.foldl (step n id) none = none := by
  induction ops with
  | nil => rfl
  | cons op rest ih =>
    rw [List.foldl_cons]
    have hs : step n id none op = none := by
      unfold step
      split
      · simp [says, h op List.mem_cons_self]
      · rfl
    rw [hs]
    exact ih fun o ho => h o (List.mem_cons_of_mem _ ho)

/-- The deletes of a run leave nothing loaded of the name on a node
that holds what the adds gave it. -/
theorem foldl_unloads (dir : Str → Str) (n : Node) (id : Str)
    (held : List Op) :
    (unloads dir held).foldl (step n id) (holds n id held) = none := by
  have key : ∀ r : List Op,
      ((r.filter (!·.delete)).map (unloadOf dir)).foldl (step n id)
        (says (r.find? (reaches n id))) = none := by
    intro r
    induction r with
    | nil => rfl
    | cons op rest ih =>
      have hrest : ∀ o, o ∈ (rest.filter (!·.delete)).map (unloadOf dir) →
          o.delete = true := by
        intro o ho
        simp only [List.mem_map] at ho
        obtain ⟨a, _, rfl⟩ := ho
        rfl
      cases hr : reaches n id op with
      | false =>
        simp only [List.find?_cons, hr]
        cases hd : op.delete with
        | true => simpa [List.filter_cons, hd] using ih
        | false =>
          simp only [List.filter_cons, hd, Bool.not_false, ite_true,
            List.map_cons, List.foldl_cons]
          unfold step
          simp only [reaches_unloadOf, hr, Bool.false_eq_true, ite_false]
          exact ih
      | true =>
        simp only [List.find?_cons, hr, says]
        cases hd : op.delete with
        | true =>
          simp only [hd, ite_true, List.filter_cons, Bool.not_true,
            Bool.false_eq_true, ite_false]
          exact foldl_deletes n id _ hrest
        | false =>
          simp only [hd, Bool.false_eq_true, ite_false, List.filter_cons,
            Bool.not_false, ite_true, List.map_cons, List.foldl_cons]
          have hs : step n id (some op.payload) (unloadOf dir op) = none := by
            have hu : reaches n id (unloadOf dir op) = true := by
              rw [reaches_unloadOf, hr]
            simp only [step, hu, ite_true, says]
            rfl
          rw [hs]
          exact foldl_deletes n id _ hrest
  have := key held.reverse
  rw [← last_eq_find, ← holds, List.filter_reverse] at this
  exact this

theorem isPrefixOf_split (held want : List Op)
    (h : held.isPrefixOf want = true) :
    want = held ++ want.drop held.length := by
  obtain ⟨t, rfl⟩ := List.isPrefixOf_iff_prefix.1 h
  simp

/-- A node that follows the merged tree, whose block of the name is
`held`, and then the run holds what the union's block gives it. -/
theorem steps_holds (dir : Str → Str) (n : Node) (id : Str)
    (log held want : List Op) (h : holds n id log = holds n id held) :
    holds n id (log ++ steps dir held want) = holds n id want := by
  rw [holds_eq_foldl, holds_eq_foldl, List.foldl_append, ← holds_eq_foldl, h,
    holds_eq_foldl]
  unfold steps
  split
  · rename_i hp
    conv => rhs; rw [isPrefixOf_split held want hp]
    rw [List.foldl_append]
  · rw [List.foldl_append, ← holds_eq_foldl, foldl_unloads]

/-- A node that holds what the merged tree's block of the name gives it
never stops at the run, when a node that holds nothing would not stop
at the union's block. -/
theorem steps_go (dir undoes : Str → Str) (hdir : ∀ p, undoes (dir p) = p)
    (n : Node) (id : Str) (held want : List Op)
    (hw : follow undoes n id (some none) want ≠ none) :
    follow undoes n id (some (holds n id held)) (steps dir held want) ≠
      none := by
  unfold steps
  split
  · rename_i hp
    rw [isPrefixOf_split held want hp, follow_append] at hw
    cases hh : follow undoes n id (some none) held with
    | none => rw [hh, follow_none] at hw; exact absurd rfl hw
    | some h =>
      have : h = holds n id held := by
        rw [holds_eq_foldl]
        exact (follow_some undoes n id held none h hh).symm
      rw [hh, this] at hw
      exact hw
  · rw [follow_append, follow_unloads dir undoes hdir]
    exact hw

theorem holds_block (n : Node) (id : Str) (ops : List Op) :
    holds n id (block id ops) = holds n id ops := by
  unfold holds
  rw [last_block]

theorem holds_held (n : Node) (id : Str) (t : Tree) :
    holds n id (block id t.min.ops) = holds n id t.ops := by
  rw [holds_block, Tree.min, holds_minFrom]

/-- A node that follows the merged tree `t` and then the steps a run
takes from the tree's snapshot holds what the union's block gives it. -/
theorem run_holds (dir : Str → Str) (n : Node) (id : Str) (t : Tree)
    (want : List Op) :
    holds n id (t.ops ++ steps dir (block id t.min.ops) want) =
      holds n id want :=
  steps_holds dir n id t.ops _ want (holds_held n id t).symm

/-- A node that followed the merged tree `t` without stopping never stops
at the steps a run takes from the tree's snapshot, when a node that
holds nothing would not stop at the union's block. -/
theorem run_go (dir undoes : Str → Str) (hdir : ∀ p, undoes (dir p) = p)
    (n : Node) (id : Str) (t : Tree) (want : List Op) (h : Option Str)
    (ht : follow undoes n id (some none) t.ops = some h)
    (hw : follow undoes n id (some none) want ≠ none) :
    follow undoes n id (some h) (steps dir (block id t.min.ops) want) ≠
      none := by
  have : h = holds n id (block id t.min.ops) := by
    rw [holds_held, holds_eq_foldl]
    exact (follow_some undoes n id t.ops none h ht).symm
  rw [this]
  exact steps_go dir undoes hdir n id _ want hw

/-! ### The deletes from the oldest add -/

/-- `union_steps_of_name()` with the deletes from the oldest add held to
the newest. -/
def stepsOldest (dir : Str → Str) (held want : List Op) : List Op :=
  if held.isPrefixOf want then want.drop held.length
  else (held.filter (!·.delete)).map (unloadOf dir) ++ want

/-- A node of architecture 1. -/
def arch1 : Node := ⟨some ([], [1]), none, fun _ => none, []⟩

/-- An add of upatch 0 for every node. -/
def addAll (payload : Nat) : Op :=
  ⟨false, [0], [payload], ⟨[], [], [], [], []⟩⟩

/-- The merged tree holds build 1 of upatch 0 on every node but those of
architecture 1, which went to build 2. -/
def heldBuilds : List Op := [addAll 1, deleteFor 1 1, addFor 2 1]

/-- A node of architecture 1 that follows the merged tree holds build 2,
and goes to build 3 of the union through the run's steps. -/
theorem newest_first_goes :
    holds arch1 [0] heldBuilds = some [2] ∧
      follow id arch1 [0] (some none) [addAll 3] = some (some [3]) ∧
      follow id arch1 [0] (some (some [2])) (steps id heldBuilds [addAll 3]) =
        some (some [3]) := by
  decide

/-- With the deletes from the oldest add, the first to reach the node
unloads build 1, which it does not hold, and stops its sync. -/
theorem oldest_first_stops :
    follow id arch1 [0] (some (some [2]))
      (stepsOldest id heldBuilds [addAll 3]) = none := by
  decide

end Shirudo.TreeMerge
