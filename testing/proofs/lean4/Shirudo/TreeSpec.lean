-- SPDX-License-Identifier: BSD-2-Clause
-- Copyright (c) 2026 Authors of shirudo

import Shirudo.TreeUnion

/-!
The union of upatch trees stated from what each source loads on a node,
not from its operations, and the classes of nodes that decide it.

`Defined ss` says that no node gets two payloads of one upatch from the
sources, and `specOn` is what their union loads on a node: the payload a
source gives it. Both read the sources only through what they load
(`defined_of_mem`, `specOn_of_mem`), so the order of the sources, a
source named twice and a source replaced by one that loads the same
change neither (`defined_perm`, `defined_dup`, `defined_congr`), and a
union named as a source counts as its own sources (`defined_flat`,
`specOn_flat`). `Realizes ss u` says that a tree `u` loads that union.

The selectors of the sources cut the nodes into finitely many classes:
for each field, each kconfig option and each label key a field of its
own, a node has one of the values the selectors name there or another,
and for the kernel release the longest prefix they name that it
continues. `tree_classes_init()` of tools/shirudo-build/tree-classes.c
makes the same classes, and `Shirudo.TreeClass` decides a union on them.
`proj` maps a node to the node of its class in `reps`, and each of those
selectors matches the two alike (`proj_matches`). What
holds on each node of `reps` so holds on every node, and `definedB`,
`realizesB` and `coveredB` decide `Defined`, `Realizes` and a cover by
several selectors exactly (`definedB_iff`, `realizesB_iff`,
`coveredB_iff`). `covers`, which follows `selector_covers()`, compares
one selector with one and is only sound. The classes need a machine no
selector names (`fresh_needed`).

`Tree.union`, which follows `tree_union_plan()` of
tools/shirudo-build/tree-merge.c, makes only a tree that realizes the
union (`union_realizes`), and refuses sources whose union is defined and
realized by one of them (`union_incomplete`, `union_canary`,
`union_readd`). That every defined union has a tree that realizes it
and that a node replays without stopping is not proved here.
-/

namespace Shirudo.TreeSpec

open Shirudo.TreeUnion
open Shirudo.TreeOverlap hiding Op ends

/-! ### The union from what the sources load -/

/-- No node gets two payloads of one upatch from the sources. -/
def Defined (ss : List Tree) : Prop :=
  ∀ n id p q s t, s ∈ ss → t ∈ ss →
    s.on n id = some p → t.on n id = some q → p = q

/-- What the union of the sources loads on a node: the payload of the
first source that gives the node one. -/
def specOn (n : Node) (id : Str) : List Tree → Option Str
  | [] => none
  | s :: rest =>
    match s.on n id with
    | some p => some p
    | none => specOn n id rest

/-- `u` loads the union of the sources: they agree, and `u` loads on
every node what their union gives it. -/
def Realizes (ss : List Tree) (u : Tree) : Prop :=
  Defined ss ∧ ∀ n id, u.on n id = specOn n id ss

theorem specOn_some (n : Node) (id p : Str) (ss : List Tree)
    (h : specOn n id ss = some p) : ∃ s, s ∈ ss ∧ s.on n id = some p := by
  induction ss with
  | nil => simp [specOn] at h
  | cons s rest ih =>
    simp only [specOn] at h
    cases hs : s.on n id with
    | some q =>
      simp only [hs] at h
      exact ⟨s, by simp, by rw [hs, h]⟩
    | none =>
      simp only [hs] at h
      obtain ⟨t, ht, htp⟩ := ih h
      exact ⟨t, List.mem_cons_of_mem _ ht, htp⟩

theorem specOn_none (n : Node) (id : Str) (ss : List Tree) :
    specOn n id ss = none ↔ ∀ s, s ∈ ss → s.on n id = none := by
  induction ss with
  | nil => simp [specOn]
  | cons s rest ih =>
    simp only [specOn, List.mem_cons, forall_eq_or_imp]
    cases s.on n id with
    | some q => simp
    | none => simp [ih]

/-- Where the sources agree, their union gives a node a payload exactly
when one of them does. -/
theorem specOn_iff (ss : List Tree) (hd : Defined ss) (n : Node) (id p : Str) :
    specOn n id ss = some p ↔ ∃ s, s ∈ ss ∧ s.on n id = some p := by
  refine ⟨specOn_some n id p ss, ?_⟩
  rintro ⟨s, hs, hsp⟩
  cases h : specOn n id ss with
  | none =>
    rw [(specOn_none n id ss).1 h s hs] at hsp
    cases hsp
  | some q =>
    obtain ⟨t, ht, htq⟩ := specOn_some n id q ss h
    rw [hd n id q p t s ht hs htq hsp]

/-- Two trees that realize one union load the same. -/
theorem realizes_equiv (ss : List Tree) (u v : Tree) (hu : Realizes ss u)
    (hv : Realizes ss v) : u ≈ v :=
  (equiv_iff u v).2 fun n id => by rw [hu.2, hv.2]

/-! ### Only what the sources load counts -/

/-- Each source of `ss` loads what a source of `ss'` loads. -/
def Within (ss ss' : List Tree) : Prop :=
  ∀ s, s ∈ ss → ∃ s', s' ∈ ss' ∧ s ≈ s'

theorem equiv_refl (s : Tree) : s ≈ s := (equiv_iff s s).2 fun _ _ => rfl

theorem equiv_symm (s t : Tree) (h : s ≈ t) : t ≈ s :=
  (equiv_iff t s).2 fun n id => ((equiv_iff s t).1 h n id).symm

theorem defined_within (ss ss' : List Tree) (h : Within ss ss')
    (hd : Defined ss') : Defined ss := by
  intro n id p q s t hs ht hsp htq
  obtain ⟨s', hs', es⟩ := h s hs
  obtain ⟨t', ht', et⟩ := h t ht
  rw [(equiv_iff _ _).1 es] at hsp
  rw [(equiv_iff _ _).1 et] at htq
  exact hd n id p q s' t' hs' ht' hsp htq

/-- Whether the sources have a union depends only on what each loads. -/
theorem defined_of_mem (ss ss' : List Tree) (h : Within ss ss')
    (h' : Within ss' ss) : Defined ss ↔ Defined ss' :=
  ⟨defined_within ss' ss h', defined_within ss ss' h⟩

/-- What the union loads depends only on what each source loads. -/
theorem specOn_of_mem (ss ss' : List Tree) (h : Within ss ss')
    (h' : Within ss' ss) (hd : Defined ss) (n : Node) (id : Str) :
    specOn n id ss = specOn n id ss' := by
  have hd' := (defined_of_mem ss ss' h h').1 hd
  cases hx : specOn n id ss with
  | none =>
    symm
    rw [specOn_none] at hx ⊢
    intro s' hs'
    obtain ⟨s, hs, e⟩ := h' s' hs'
    rw [(equiv_iff _ _).1 e]
    exact hx s hs
  | some p =>
    symm
    rw [specOn_iff ss' hd']
    obtain ⟨s, hs, hsp⟩ := specOn_some n id p ss hx
    obtain ⟨s', hs', e⟩ := h s hs
    exact ⟨s', hs', by rw [← (equiv_iff _ _).1 e]; exact hsp⟩

theorem within_perm (ss ss' : List Tree) (h : ss.Perm ss') : Within ss ss' :=
  fun s hs => ⟨s, h.mem_iff.1 hs, equiv_refl s⟩

/-- The order of the sources does not matter. -/
theorem defined_perm (ss ss' : List Tree) (h : ss.Perm ss') :
    Defined ss ↔ Defined ss' :=
  defined_of_mem ss ss' (within_perm ss ss' h) (within_perm ss' ss h.symm)

theorem within_dup (a : Tree) (rest : List Tree) :
    Within (a :: a :: rest) (a :: rest) := by
  intro s hs
  refine ⟨s, ?_, equiv_refl s⟩
  rcases List.mem_cons.1 hs with rfl | hs
  · simp
  · exact hs

/-- A source named twice counts once. -/
theorem defined_dup (a : Tree) (rest : List Tree) :
    Defined (a :: a :: rest) ↔ Defined (a :: rest) :=
  defined_of_mem _ _ (within_dup a rest)
    (fun s hs => ⟨s, List.mem_cons_of_mem _ hs, equiv_refl s⟩)

theorem within_congr (a a' : Tree) (rest : List Tree) (e : a ≈ a') :
    Within (a :: rest) (a' :: rest) := by
  intro s hs
  rcases List.mem_cons.1 hs with rfl | hs
  · exact ⟨a', by simp, e⟩
  · exact ⟨s, List.mem_cons_of_mem _ hs, equiv_refl s⟩

/-- A source may be replaced by one that loads the same. -/
theorem defined_congr (a a' : Tree) (rest : List Tree) (e : a ≈ a') :
    Defined (a :: rest) ↔ Defined (a' :: rest) :=
  defined_of_mem _ _ (within_congr a a' rest e)
    (within_congr a' a rest (equiv_symm a a' e))

theorem flat_to (ss rest : List Tree) (m : Tree) (hm : Realizes ss m)
    (n : Node) (id p : Str) (x : Tree) (hx : x ∈ m :: rest)
    (hp : x.on n id = some p) : ∃ y, y ∈ ss ++ rest ∧ y.on n id = some p := by
  rcases List.mem_cons.1 hx with rfl | hx
  · rw [hm.2] at hp
    obtain ⟨y, hy, hyp⟩ := specOn_some n id p ss hp
    exact ⟨y, List.mem_append_left _ hy, hyp⟩
  · exact ⟨x, List.mem_append_right _ hx, hp⟩

theorem flat_from (ss rest : List Tree) (m : Tree) (hm : Realizes ss m)
    (n : Node) (id p : Str) (y : Tree) (hy : y ∈ ss ++ rest)
    (hp : y.on n id = some p) : ∃ x, x ∈ m :: rest ∧ x.on n id = some p := by
  rcases List.mem_append.1 hy with hy | hy
  · exact ⟨m, by simp, by rw [hm.2]; exact (specOn_iff ss hm.1 n id p).2 ⟨y, hy, hp⟩⟩
  · exact ⟨y, List.mem_cons_of_mem _ hy, hp⟩

/-- A union named as a source has a union with the others exactly when
its own sources do. -/
theorem defined_flat (ss rest : List Tree) (m : Tree) (hm : Realizes ss m) :
    Defined (m :: rest) ↔ Defined (ss ++ rest) := by
  constructor
  · intro hd n id p q s t hs ht hsp htq
    obtain ⟨x, hx, hxp⟩ := flat_from ss rest m hm n id p s hs hsp
    obtain ⟨y, hy, hyq⟩ := flat_from ss rest m hm n id q t ht htq
    exact hd n id p q x y hx hy hxp hyq
  · intro hd n id p q s t hs ht hsp htq
    obtain ⟨x, hx, hxp⟩ := flat_to ss rest m hm n id p s hs hsp
    obtain ⟨y, hy, hyq⟩ := flat_to ss rest m hm n id q t ht htq
    exact hd n id p q x y hx hy hxp hyq

/-- ... and that union loads what the union of its own sources and the
others does. -/
theorem specOn_flat (ss rest : List Tree) (m : Tree) (hm : Realizes ss m)
    (hd : Defined (m :: rest)) (n : Node) (id : Str) :
    specOn n id (m :: rest) = specOn n id (ss ++ rest) := by
  have hd' := (defined_flat ss rest m hm).1 hd
  cases hx : specOn n id (m :: rest) with
  | none =>
    symm
    rw [specOn_none] at hx ⊢
    intro y hy
    cases hyp : y.on n id with
    | none => rfl
    | some p =>
      obtain ⟨x, hx', hxp⟩ := flat_from ss rest m hm n id p y hy hyp
      rw [hx x hx'] at hxp
      cases hxp
  | some p =>
    symm
    rw [specOn_iff _ hd']
    obtain ⟨x, hx', hxp⟩ := specOn_some n id p _ hx
    exact flat_to ss rest m hm n id p x hx' hxp

/-! ### `Tree.union` realizes the union it makes -/

/-- A tree `Tree.union` makes loads the union of its sources. -/
theorem union_realizes (ss : List Tree) (u : Tree)
    (h : Tree.union ss = some u) : Realizes ss u := by
  have hd : Defined ss := by
    intro n id p q s t hs ht hsp htq
    have hp := (union_on ss u n id p h).2 ⟨s, hs, hsp⟩
    have hq := (union_on ss u n id q h).2 ⟨t, ht, htq⟩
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
      have := (union_on ss u n id p h).2 ⟨s, hs, hsp⟩
      rw [hu] at this
      cases this
  | some p =>
    symm
    exact (specOn_iff ss hd n id p).2 ((union_on ss u n id p h).1 hu)

/-! ### The classes of nodes -/

theorem all_congr' {α : Type} (l : List α) (f g : α → Bool)
    (h : ∀ x, x ∈ l → f x = g x) : l.all f = l.all g := by
  induction l with
  | nil => rfl
  | cons x rest ih =>
    simp only [List.all_cons]
    rw [h x (by simp), ih (fun y hy => h y (by simp [hy]))]

theorem any_congr' {α : Type} (l : List α) (f g : α → Bool)
    (h : ∀ x, x ∈ l → f x = g x) : l.any f = l.any g := by
  induction l with
  | nil => rfl
  | cons x rest ih =>
    simp only [List.any_cons]
    rw [h x (by simp), ih (fun y hy => h y (by simp [hy]))]

/-- The selectors of the operations of the sources. -/
def selectorsOf (ss : List Tree) : List Selector :=
  ss.flatMap (fun t => t.ops.map (·.selector))

theorem mem_selectorsOf (ss : List Tree) (t : Tree) (o : Op) (ht : t ∈ ss)
    (ho : o ∈ t.ops) : o.selector ∈ selectorsOf ss :=
  List.mem_flatMap.2 ⟨t, ht, List.mem_map.2 ⟨o, ho, rfl⟩⟩

/-- The values the selectors name in one list field. -/
def named (f : Selector → List Str) (σ : List Selector) : List Str :=
  uniq (σ.flatMap f)

/-- The keys the selectors name in a field of pairs. -/
def keysOf (f : Selector → List Pair) (σ : List Selector) : List Str :=
  uniq (σ.flatMap (fun s => (f s).map (·.key)))

/-- The values the selectors name for one key of a field of pairs. -/
def valuesFor (f : Selector → List Pair) (σ : List Selector) (k : Str) :
    List Str :=
  uniq (σ.flatMap (fun s => ((f s).filter (·.key == k)).flatMap (·.values)))

theorem mem_named (f : Selector → List Str) (σ : List Selector) (s : Selector)
    (hs : s ∈ σ) (x : Str) (hx : x ∈ f s) : x ∈ named f σ :=
  (mem_uniq _ _).2 (List.mem_flatMap.2 ⟨s, hs, hx⟩)

theorem mem_keysOf (f : Selector → List Pair) (σ : List Selector)
    (s : Selector) (hs : s ∈ σ) (p : Pair) (hp : p ∈ f s) :
    p.key ∈ keysOf f σ :=
  (mem_uniq _ _).2 (List.mem_flatMap.2 ⟨s, hs, List.mem_map.2 ⟨p, hp, rfl⟩⟩)

theorem mem_valuesFor (f : Selector → List Pair) (σ : List Selector)
    (s : Selector) (hs : s ∈ σ) (p : Pair) (hp : p ∈ f s) (v : Str)
    (hv : v ∈ p.values) : v ∈ valuesFor f σ p.key :=
  (mem_uniq _ _).2 (List.mem_flatMap.2 ⟨s, hs, List.mem_flatMap.2
    ⟨p, List.mem_filter.2 ⟨hp, by simp⟩, hv⟩⟩)

/-- The length of the longest string of the list. -/
def longest (l : List Str) : Nat := l.foldr (fun s m => max s.length m) 0

theorem length_le_longest : ∀ (l : List Str) (s : Str), s ∈ l →
    s.length ≤ longest l
  | [], _, h => by cases h
  | x :: rest, s, h => by
    unfold longest
    rw [List.foldr_cons]
    rcases List.mem_cons.1 h with rfl | h
    · exact Nat.le_max_left _ _
    · exact Nat.le_trans (length_le_longest rest s h) (Nat.le_max_right _ _)

/-- A string the list does not hold. -/
def fresh (l : List Str) : Str := List.replicate (longest l + 1) 0

theorem fresh_not_mem (l : List Str) : fresh l ∉ l := by
  intro h
  have := length_le_longest l (fresh l) h
  simp [fresh] at this
  omega

/-- `v` where the list names it, `other` where it does not. -/
def keep (l : List Str) (other v : Str) : Str := if v ∈ l then v else other

/-- A value where the list names it, none where it does not. -/
def keepOpt (l : List Str) : Option Str → Option Str
  | some v => if v ∈ l then some v else none
  | none => none

/-- Each value a list names, or none. -/
def opts (l : List Str) : List (Option Str) := none :: l.map some

theorem keep_mem (l : List Str) (v : Str) : keep l (fresh l) v ∈ fresh l :: l := by
  unfold keep
  split
  · rename_i h
    exact List.mem_cons_of_mem _ h
  · simp

theorem keepOpt_mem (l : List Str) (v : Option Str) : keepOpt l v ∈ opts l := by
  cases v with
  | none => simp [keepOpt, opts]
  | some w =>
    simp only [keepOpt]
    split
    · rename_i h
      simp [opts, h]
    · simp [opts]

theorem listHolds_keep (l sub : List Str) (other v : Str)
    (hsub : ∀ x, x ∈ sub → x ∈ l) (ho : other ∉ sub) :
    listHolds sub (keep l other v) = listHolds sub v := by
  unfold keep
  split
  · rfl
  · rename_i hv
    have h1 : listHolds sub v = false := by
      rw [← Bool.not_eq_true, listHolds_iff]
      exact fun h => hv (hsub v h)
    have h2 : listHolds sub other = false := by
      rw [← Bool.not_eq_true, listHolds_iff]
      exact ho
    rw [h1, h2]

theorem buildIdHeld_keep (l ids : List Str) (hsub : ∀ x, x ∈ ids → x ∈ l)
    (b : Option Str) : buildIdHeld (keepOpt l b) ids = buildIdHeld b ids := by
  cases b with
  | none => rfl
  | some v =>
    simp only [keepOpt]
    split
    · rfl
    · rename_i hv
      simp only [buildIdHeld]
      symm
      rw [← Bool.not_eq_true, listHolds_iff]
      exact fun h => hv (hsub v h)

theorem pairHeld_keep (l : List Str) (value value' : Str → Option Str) (p : Pair)
    (hv : value' p.key = keepOpt l (value p.key))
    (hsub : ∀ x, x ∈ p.values → x ∈ l) :
    pairHeld value' p = pairHeld value p := by
  unfold pairHeld
  rw [hv]
  cases value p.key with
  | none => rfl
  | some v =>
    by_cases hvl : v ∈ l
    · simp [keepOpt, hvl]
    · have h1 : listHolds p.values v = false := by
        rw [← Bool.not_eq_true, listHolds_iff]
        exact fun h' => hvl (hsub v h')
      simp [keepOpt, hvl, h1]

/-- Of the prefixes of the list the release continues, the one that
continues all the others, or the empty prefix, which every release
continues. -/
def deepest (release : Str) : List Str → Str
  | [] => []
  | p :: rest =>
    if prefixMatches release p && prefixMatches p (deepest release rest) then p
    else deepest release rest

theorem deepest_matches (release : Str) (l : List Str) :
    prefixMatches release (deepest release l) = true := by
  induction l with
  | nil => simp [deepest, prefixMatches]
  | cons p rest ih =>
    simp only [deepest]
    split
    · rename_i h
      simp only [Bool.and_eq_true] at h
      exact h.1
    · exact ih

theorem deepest_mem (release : Str) (l : List Str) :
    deepest release l ∈ [] :: l := by
  induction l with
  | nil => simp [deepest]
  | cons p rest ih =>
    simp only [deepest]
    split
    · simp
    · rcases List.mem_cons.1 ih with h | h
      · rw [h]
        simp
      · exact List.mem_cons_of_mem _ (List.mem_cons_of_mem _ h)

theorem deepest_continues (release : Str) (l : List Str) (q : Str)
    (hq : q ∈ l) (hr : prefixMatches release q = true) :
    prefixMatches (deepest release l) q = true := by
  induction l with
  | nil => cases hq
  | cons p rest ih =>
    simp only [deepest]
    split
    · rename_i h
      simp only [Bool.and_eq_true] at h
      rcases List.mem_cons.1 hq with rfl | hq
      · exact prefixMatches_self _
      · exact prefix_within p (deepest release rest) q (ih hq) h.2
    · rename_i h
      rcases List.mem_cons.1 hq with rfl | hq
      · rcases prefixes_meet release q (deepest release rest) hr
            (deepest_matches release rest) with h' | h'
        · simp [hr, h'] at h
        · exact h'
      · exact ih hq

/-- The release of a class continues the prefixes the node's continues. -/
theorem deepest_iff (release : Str) (l : List Str) (q : Str) (hq : q ∈ l) :
    prefixMatches (deepest release l) q = prefixMatches release q := by
  rw [Bool.eq_iff_iff]
  exact ⟨fun h => prefix_within release (deepest release l) q h
      (deepest_matches release l),
    deepest_continues release l q hq⟩

/-- The pairs of the keys a choice gives a value. -/
def zipPairs : List Str → List (Option Str) → List (Str × Str)
  | [], _ => []
  | _ :: _, [] => []
  | k :: keys, some v :: cs => (k, v) :: zipPairs keys cs
  | _ :: keys, none :: cs => zipPairs keys cs

theorem kvValue_zipPairs (keys : List Str) (g : Str → Option Str) (k : Str) :
    kvValue (zipPairs keys (keys.map g)) k = if k ∈ keys then g k else none := by
  induction keys with
  | nil => simp [zipPairs, kvValue]
  | cons x rest ih =>
    simp only [List.map_cons]
    cases hx : g x with
    | none =>
      simp only [zipPairs, ih, List.mem_cons]
      by_cases hk : k = x
      · subst hk
        simp [hx]
      · simp [hk]
    | some v =>
      simp only [zipPairs, kvValue, ih, List.mem_cons]
      by_cases hk : k = x
      · subst hk
        simp [hx]
      · have : (x == k) = false := by
          simp only [beq_eq_false_iff_ne]
          exact fun h => hk h.symm
        simp [this, hk]

/-- Every list that takes one value of each list, in order. -/
def choices {α : Type} : List (List α) → List (List α)
  | [] => [[]]
  | c :: cs => c.flatMap (fun x => (choices cs).map (x :: ·))

theorem map_mem_choices {α β : Type} (keys : List α) (c : α → List β)
    (g : α → β) (h : ∀ k, g k ∈ c k) : keys.map g ∈ choices (keys.map c) := by
  induction keys with
  | nil => simp [choices]
  | cons k rest ih =>
    simp only [List.map_cons, choices, List.mem_flatMap, List.mem_map]
    exact ⟨g k, h k, rest.map g, ih, rfl⟩

/-- The node of a class: a release and a machine, a build ID or none,
and a value or none for each kconfig option and each label key the
selectors name. -/
def classNode (σ : List Selector) (release machine : Str) (build : Option Str)
    (kc lc : List (Option Str)) : Node :=
  ⟨some (release, machine), build,
    kvValue (zipPairs (keysOf Selector.kconfig σ) kc),
    zipPairs (keysOf Selector.labels σ) lc⟩

/-- A node `uname()` fails on, which only the wildcard matches. -/
def blindNode : Node := ⟨none, none, fun _ => none, []⟩

/-- A node of each class. -/
def reps (σ : List Selector) : List Node :=
  blindNode ::
    ([] :: named Selector.releasePrefix σ).flatMap fun release =>
      (fresh (named Selector.architecture σ) ::
          named Selector.architecture σ).flatMap fun machine =>
        (opts (named Selector.buildId σ)).flatMap fun build =>
          (choices ((keysOf Selector.kconfig σ).map fun k =>
              opts (valuesFor Selector.kconfig σ k))).flatMap fun kc =>
            (choices ((keysOf Selector.labels σ).map fun k =>
                opts (valuesFor Selector.labels σ k))).map fun lc =>
              classNode σ release machine build kc lc

/-- The node of the class of `n`. -/
def proj (σ : List Selector) (n : Node) : Node :=
  match n.uname with
  | none => blindNode
  | some (release, machine) =>
    classNode σ (deepest release (named Selector.releasePrefix σ))
      (keep (named Selector.architecture σ)
        (fresh (named Selector.architecture σ)) machine)
      (keepOpt (named Selector.buildId σ) n.buildId)
      ((keysOf Selector.kconfig σ).map fun k =>
        keepOpt (valuesFor Selector.kconfig σ k) (n.kconfig k))
      ((keysOf Selector.labels σ).map fun k =>
        keepOpt (valuesFor Selector.labels σ k) (kvValue n.labels k))

theorem proj_mem (σ : List Selector) (n : Node) : proj σ n ∈ reps σ := by
  unfold proj
  cases n.uname with
  | none => simp [reps]
  | some rm =>
    obtain ⟨release, machine⟩ := rm
    refine List.mem_cons_of_mem _ (List.mem_flatMap.2 ⟨_, deepest_mem _ _,
      List.mem_flatMap.2 ⟨_, keep_mem _ machine,
        List.mem_flatMap.2 ⟨_, keepOpt_mem _ _,
          List.mem_flatMap.2 ⟨_, map_mem_choices _ _ _ (fun k => keepOpt_mem _ _),
            List.mem_map.2 ⟨_, map_mem_choices _ _ _ (fun k => keepOpt_mem _ _),
              rfl⟩⟩⟩⟩⟩)

theorem classNode_matchesOn (σ : List Selector) (n : Node) (release machine : Str)
    (s : Selector) (hs : s ∈ σ) :
    matchesOn (deepest release (named Selector.releasePrefix σ))
        (keep (named Selector.architecture σ)
          (fresh (named Selector.architecture σ)) machine)
        (classNode σ (deepest release (named Selector.releasePrefix σ))
          (keep (named Selector.architecture σ)
            (fresh (named Selector.architecture σ)) machine)
          (keepOpt (named Selector.buildId σ) n.buildId)
          ((keysOf Selector.kconfig σ).map fun k =>
            keepOpt (valuesFor Selector.kconfig σ k) (n.kconfig k))
          ((keysOf Selector.labels σ).map fun k =>
            keepOpt (valuesFor Selector.labels σ k) (kvValue n.labels k))) s =
      matchesOn release machine n s := by
  have e1 : s.releasePrefix.any
        (fun p => prefixMatches (deepest release (named Selector.releasePrefix σ)) p) =
      s.releasePrefix.any (fun p => prefixMatches release p) :=
    any_congr' _ _ _ fun p hp =>
      deepest_iff release _ p (mem_named _ σ s hs p hp)
  have e2 : buildIdHeld (keepOpt (named Selector.buildId σ) n.buildId) s.buildId =
      buildIdHeld n.buildId s.buildId :=
    buildIdHeld_keep _ _ (fun x hx => mem_named _ σ s hs x hx) _
  have e3 : listHolds s.architecture (keep (named Selector.architecture σ)
        (fresh (named Selector.architecture σ)) machine) =
      listHolds s.architecture machine :=
    listHolds_keep _ _ _ _ (fun x hx => mem_named _ σ s hs x hx)
      (fun h => fresh_not_mem _ (mem_named _ σ s hs _ h))
  have e4 : s.kconfig.all (pairHeld (kvValue (zipPairs (keysOf Selector.kconfig σ)
        ((keysOf Selector.kconfig σ).map fun k =>
          keepOpt (valuesFor Selector.kconfig σ k) (n.kconfig k))))) =
      s.kconfig.all (pairHeld n.kconfig) :=
    all_congr' _ _ _ fun p hp =>
      pairHeld_keep _ _ _ p
        (by rw [kvValue_zipPairs, ite_eq_left (mem_keysOf _ σ s hs p hp)])
        (fun v hv => mem_valuesFor _ σ s hs p hp v hv)
  have e5 : s.labels.all (pairHeld (kvValue (zipPairs (keysOf Selector.labels σ)
        ((keysOf Selector.labels σ).map fun k =>
          keepOpt (valuesFor Selector.labels σ k) (kvValue n.labels k))))) =
      s.labels.all (pairHeld (kvValue n.labels)) :=
    all_congr' _ _ _ fun p hp =>
      pairHeld_keep _ _ _ p
        (by rw [kvValue_zipPairs, ite_eq_left (mem_keysOf _ σ s hs p hp)])
        (fun v hv => mem_valuesFor _ σ s hs p hp v hv)
  unfold matchesOn classNode
  rw [e1, e2, e3, e4, e5]

/-- A selector of `σ` matches the node of a node's class as it matches
the node. -/
theorem proj_matches (σ : List Selector) (n : Node) (s : Selector) (hs : s ∈ σ) :
    selectorMatches (proj σ n) s = selectorMatches n s := by
  unfold proj
  cases hu : n.uname with
  | none => simp [selectorMatches, blindNode, hu]
  | some rm =>
    obtain ⟨release, machine⟩ := rm
    simp only [selectorMatches, hu]
    rw [show (classNode σ _ _ _ _ _).uname = some _ from rfl]
    simp only
    rw [classNode_matchesOn σ n release machine s hs]

theorem last_congr (n m : Node) (id : Str) (ops : List Op)
    (h : ∀ o, o ∈ ops → selectorMatches m o.selector = selectorMatches n o.selector) :
    last m id ops = last n id ops := by
  induction ops with
  | nil => rfl
  | cons op rest ih =>
    have hr : reaches m id op = reaches n id op := by
      unfold reaches
      rw [h op (by simp)]
    simp only [last, hr, ih (fun o ho => h o (by simp [ho]))]

/-- A source loads on the node of a node's class what it loads on the
node, where the classes are those of its selectors. -/
theorem on_proj (ss : List Tree) (n : Node) (id : Str) (t : Tree) (ht : t ∈ ss) :
    t.on (proj (selectorsOf ss) n) id = t.on n id := by
  unfold Tree.on holds
  rw [last_congr n (proj (selectorsOf ss) n) id t.ops
    (fun o ho => proj_matches _ n o.selector (mem_selectorsOf ss t o ht ho))]

theorem on_none_of_not_name (ts : List Tree) (t : Tree) (ht : t ∈ ts)
    (n : Node) (id : Str) (hid : id ∉ names ts) : t.on n id = none := by
  unfold Tree.on holds
  rw [(last_none_iff n id t.ops).2]
  · rfl
  · intro op hop
    unfold reaches
    cases h : (op.id == id)
    · rfl
    · exact absurd ((mem_names ts id).2 ⟨t, ht, op, hop, beq_iff_eq.1 h⟩) hid

theorem specOn_congr (ss : List Tree) (n m : Node) (id : Str)
    (h : ∀ s, s ∈ ss → s.on m id = s.on n id) :
    specOn m id ss = specOn n id ss := by
  induction ss with
  | nil => rfl
  | cons s rest ih =>
    simp only [specOn, h s (by simp), ih (fun t ht => h t (by simp [ht]))]

/-! ### Deciding on one node of each class -/

/-- Two payloads a node is given are one. -/
def agree : Option Str → Option Str → Bool
  | some p, some q => p == q
  | _, _ => true

theorem agree_iff (a b : Option Str) :
    agree a b = true ↔ ∀ p q, a = some p → b = some q → p = q := by
  cases a <;> cases b <;> simp [agree]

/-- `Defined` on a node of each class. -/
def definedB (ss : List Tree) : Bool :=
  (reps (selectorsOf ss)).all fun r =>
    (names ss).all fun id =>
      ss.all fun s => ss.all fun t => agree (s.on r id) (t.on r id)

theorem definedB_iff (ss : List Tree) : definedB ss = true ↔ Defined ss := by
  unfold definedB
  simp only [List.all_eq_true, agree_iff]
  constructor
  · intro h n id p q s t hs ht hsp htq
    have hid : id ∈ names ss := Decidable.byContradiction fun hid => by
      rw [on_none_of_not_name ss s hs n id hid] at hsp
      cases hsp
    exact h _ (proj_mem _ n) id hid s hs t ht p q
      (by rw [on_proj ss n id s hs]; exact hsp)
      (by rw [on_proj ss n id t ht]; exact htq)
  · intro hd r _ id _ s hs t ht p q hsp htq
    exact hd r id p q s t hs ht hsp htq

instance (ss : List Tree) : Decidable (Defined ss) :=
  decidable_of_iff _ (definedB_iff ss)

/-- `Realizes` on a node of each class. -/
def realizesB (ss : List Tree) (u : Tree) : Bool :=
  definedB ss && (reps (selectorsOf (u :: ss))).all fun r =>
    (names (u :: ss)).all fun id => u.on r id == specOn r id ss

theorem realizesB_iff (ss : List Tree) (u : Tree) :
    realizesB ss u = true ↔ Realizes ss u := by
  unfold realizesB Realizes
  rw [Bool.and_eq_true, definedB_iff]
  simp only [List.all_eq_true, beq_iff_eq]
  constructor
  · rintro ⟨hd, h⟩
    refine ⟨hd, fun n id => ?_⟩
    by_cases hid : id ∈ names (u :: ss)
    · have := h _ (proj_mem _ n) id hid
      rw [on_proj (u :: ss) n id u (by simp)] at this
      rw [this]
      exact specOn_congr ss _ _ id
        (fun s hs => on_proj (u :: ss) n id s (List.mem_cons_of_mem _ hs))
    · rw [on_none_of_not_name (u :: ss) u (by simp) n id hid]
      symm
      rw [specOn_none]
      exact fun s hs =>
        on_none_of_not_name (u :: ss) s (List.mem_cons_of_mem _ hs) n id hid
  · rintro ⟨hd, h⟩
    exact ⟨hd, fun r _ id _ => h r id⟩

instance (ss : List Tree) (u : Tree) : Decidable (Realizes ss u) :=
  decidable_of_iff _ (realizesB_iff ss u)

/-! ### A cover by several selectors -/

/-- Every node `inner` matches one of `outers` matches. -/
def CoveredBy (inner : Selector) (outers : List Selector) : Prop :=
  ∀ n, selectorMatches n inner = true →
    ∃ o, o ∈ outers ∧ selectorMatches n o = true

/-- `CoveredBy` on a node of each class. -/
def coveredB (inner : Selector) (outers : List Selector) : Bool :=
  (reps (inner :: outers)).all fun r =>
    !selectorMatches r inner || outers.any (selectorMatches r)

theorem coveredB_iff (inner : Selector) (outers : List Selector) :
    coveredB inner outers = true ↔ CoveredBy inner outers := by
  unfold coveredB CoveredBy
  simp only [List.all_eq_true, Bool.or_eq_true, Bool.not_eq_eq_eq_not,
    Bool.not_true, List.any_eq_true]
  constructor
  · intro h n hn
    have hi := proj_matches (inner :: outers) n inner (by simp)
    rcases h _ (proj_mem _ n) with h1 | ⟨o, ho, hm⟩
    · rw [hi, hn] at h1
      cases h1
    · exact ⟨o, ho, by
        rw [← proj_matches (inner :: outers) n o (List.mem_cons_of_mem _ ho)]
        exact hm⟩
  · intro h r _
    cases hr : selectorMatches r inner
    · exact Or.inl rfl
    · exact Or.inr (h r hr)

/-- `covers` of one selector is a cover by it alone. -/
theorem covers_coveredBy (outer inner : Selector)
    (h : covers outer inner = true) : CoveredBy inner [outer] :=
  fun n hn => ⟨outer, by simp, covers_sound n outer inner h hn⟩

/-! ### Examples -/

/-- The selector of every node. -/
def every : Selector := ⟨[], [], [], [], []⟩

/-- Nodes of the architectures. -/
def archs (as : List Nat) : Selector := ⟨[], [], as.map (fun a => [a]), [], []⟩

/-- Nodes whose label 5 has one of the values. -/
def role (vs : List Nat) : Selector := ⟨[], [], [], [], [⟨[5], vs.map (fun v => [v])⟩]⟩

/-- Two selectors cover one that neither covers alone. -/
theorem cover_by_two :
    CoveredBy (archs [1, 2]) [archs [1], archs [2]] ∧
      covers (archs [1]) (archs [1, 2]) = false ∧
      covers (archs [2]) (archs [1, 2]) = false :=
  ⟨(coveredB_iff _ _).1 (by decide), by decide, by decide⟩

/-- The same for a label, whose values are any strings. -/
theorem cover_by_two_labels : CoveredBy (role [1, 2]) [role [1], role [2]] :=
  (coveredB_iff _ _).1 (by decide)

/-- A label selector does not cover every node, whatever values it
lists: a node may hold another value or none. -/
theorem label_not_every : ¬ CoveredBy every [role [1, 2]] :=
  fun h => absurd ((coveredB_iff _ _).2 h) (by decide)

def addEvery (payload : Nat) : Op := ⟨false, [0], [payload], every⟩

/-- Two builds on every node have no union. -/
theorem undefined_two_builds : ¬ Defined [⟨[addEvery 1]⟩, ⟨[addEvery 2]⟩] := by
  decide

/-- `Tree.union` refuses a build on every node with the same build on
the nodes of one architecture, though the first source is their union. -/
theorem union_incomplete :
    Tree.union [⟨[addEvery 1]⟩, ⟨[addFor 1 1]⟩] = none ∧
      Realizes [⟨[addEvery 1]⟩, ⟨[addFor 1 1]⟩] ⟨[addEvery 1]⟩ :=
  ⟨by decide, by decide⟩

/-- A canary of build 2 on architecture 1, taken back. -/
def canary : Tree :=
  ⟨[addEvery 1, deleteFor 1 1, addFor 2 1, deleteFor 2 1]⟩

/-- `Tree.union` refuses the canary with a source that never ran it,
though the two load the same and the second is their union. -/
theorem union_canary :
    Tree.union [canary, ⟨[addEvery 1, deleteFor 1 1]⟩] = none ∧
      Realizes [canary, ⟨[addEvery 1, deleteFor 1 1]⟩]
        ⟨[addEvery 1, deleteFor 1 1]⟩ :=
  ⟨by decide, by decide⟩

/-- `Tree.union` refuses a build added again on every node after a delete
took it from some, with a source that added it once, though the two
load the same and the second is their union. -/
theorem union_readd :
    Tree.union [⟨[addEvery 1, deleteFor 1 1, addEvery 1]⟩, ⟨[addEvery 1]⟩] = none ∧
      Realizes [⟨[addEvery 1, deleteFor 1 1, addEvery 1]⟩, ⟨[addEvery 1]⟩]
        ⟨[addEvery 1]⟩ :=
  ⟨by decide, by decide⟩

/-- A selector of every node whose `uname()` works. -/
def anyRelease : Selector := ⟨[[]], [], [], [], []⟩

/-- The classes need a machine no selector names: on the nodes of the
named machines alone, `archs [1]` would seem to cover `anyRelease`. -/
theorem fresh_needed :
    ((reps [anyRelease, archs [1]]).filter fun r =>
        r.uname.map Prod.snd != some (fresh [[1]])).all
      (fun r => !selectorMatches r anyRelease ||
        selectorMatches r (archs [1])) = true ∧
      ¬ CoveredBy anyRelease [archs [1]] :=
  ⟨by decide, fun h => absurd ((coveredB_iff _ _).2 h) (by decide)⟩

end Shirudo.TreeSpec
