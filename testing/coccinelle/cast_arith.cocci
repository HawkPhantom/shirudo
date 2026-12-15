// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo
//
// A cast binds tighter than +, so (struct b *)a + n steps n struct b
// from where a points, where (struct b *)(a + n) steps n of a's own type.
// A pointer to a type wider than a byte, cast to a type of another size
// and then stepped, at once or through a local that keeps it, lands
// elsewhere. Step the pointer in its own type, or a byte pointer by a
// byte count, before the cast. Integer types of one width, such as int
// and __u32, are left alone.

virtual report

@initialize:python@
@@
BYTES = ("char", "unsigned char", "signed char", "__u8", "__s8", "void")
WIDTH = {
    "short": 2, "unsigned short": 2, "__u16": 2, "__s16": 2,
    "__le16": 2, "__be16": 2,
    "int": 4, "unsigned int": 4, "__u32": 4, "__s32": 4,
    "__le32": 4, "__be32": 4,
    "long": 8, "unsigned long": 8, "long long": 8,
    "unsigned long long": 8, "__u64": 8, "__s64": 8,
    "__le64": 8, "__be64": 8, "size_t": 8, "ssize_t": 8,
}

def bare(t):
    return " ".join(w for w in t.split() if w not in ("const", "volatile"))

def other_width(t1, t2):
    a, b = bare(t1), bare(t2)
    if a == b or a in BYTES or b in BYTES:
        return False
    return a not in WIDTH or b not in WIDTH or WIDTH[a] != WIDTH[b]

def stepped(p, t1, t2):
    coccilib.report.print_report(p[0],
        "a %s pointer cast to %s * and then stepped" % (bare(t1), bare(t2)))

@direct@
attribute name SEC;
type T1, T2;
T1 *E;
expression E1, E3, N;
position p;
@@
(
  (T2 *)(E1 + E3) + N
|
  (T2 *)(E1 - E3) + N
|
  (T2 *)(E1 + E3) - N
|
  (T2 *)(E1 - E3) - N
|
  ((T2 *)(E1 + E3))[N]
|
  ((T2 *)(E1 - E3))[N]
|
  (T2 *)E@p + N
|
  (T2 *)E@p - N
|
  ((T2 *)E@p)[N]
)

@kept exists@
type T1, T2;
T1 *E;
T2 *Q;
expression E1, E3, E2, N;
position p;
@@
(
  Q = (T2 *)(E1 + E3);
|
  Q = (T2 *)(E1 - E3);
|
  Q = (void *)(E1 + E3);
|
  Q = (void *)(E1 - E3);
|
  Q = (const void *)(E1 + E3);
|
  Q = (const void *)(E1 - E3);
|
  Q = (T2 *)E@p;
|
  Q = (void *)E@p;
|
  Q = (const void *)E@p;
)
  ... when != Q = E2
      when != &Q
(
  Q + N
|
  Q - N
|
  Q[N]
|
  Q++
|
  ++Q
|
  Q--
|
  --Q
|
  Q += N
|
  Q -= N
)

@kept_init exists@
type T1, T2;
T1 *E;
identifier Q;
expression E1, E3, E2, N;
position p;
@@
(
  T2 *Q = (T2 *)(E1 + E3);
|
  T2 *Q = (T2 *)(E1 - E3);
|
  T2 *Q = (void *)(E1 + E3);
|
  T2 *Q = (void *)(E1 - E3);
|
  T2 *Q = (const void *)(E1 + E3);
|
  T2 *Q = (const void *)(E1 - E3);
|
  T2 *Q = (T2 *)E@p;
|
  T2 *Q = (void *)E@p;
|
  T2 *Q = (const void *)E@p;
)
  ... when != Q = E2
      when != &Q
(
  Q + N
|
  Q - N
|
  Q[N]
|
  Q++
|
  ++Q
|
  Q--
|
  --Q
|
  Q += N
|
  Q -= N
)

@script:python depends on report@
p << direct.p;
T1 << direct.T1;
T2 << direct.T2;
N << direct.N;
@@
if N != "0" and other_width(T1, T2):
    stepped(p, T1, T2)

@script:python depends on report@
p << kept.p;
T1 << kept.T1;
T2 << kept.T2;
N << kept.N = "1";
@@
if N != "0" and other_width(T1, T2):
    stepped(p, T1, T2)

@script:python depends on report@
p << kept_init.p;
T1 << kept_init.T1;
T2 << kept_init.T2;
N << kept_init.N = "1";
@@
if N != "0" and other_width(T1, T2):
    stepped(p, T1, T2)
