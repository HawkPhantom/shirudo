# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""Which operations of a upatch tree a snapshot keeps, from the rule of
the format page, for the tests that hold a snapshot bpm tree append
published, or what a node applied of one, against it."""


def covers(outer, inner):
    """Whether a selector outer matches every node that inner matches."""
    for key, want in outer.items():
        have = inner.get(key)
        if have is None:
            return False
        if isinstance(want, dict):
            if not covers(want, have):
                return False
        elif not set(have) <= set(want):
            return False
    return True


def in_effect(ops):
    """The operations a snapshot after ops keeps: an add until a later
    delete of its upatch reaches every node it reaches, a delete while an
    add of its upatch before it is kept."""
    kept = []
    for i, op in enumerate(ops):
        if op["op"] == "add":
            if any(d["op"] == "delete" and d["id"] == op["id"] and
                   covers(d.get("selector", {}), op.get("selector", {}))
                   for d in ops[i + 1:]):
                continue
        elif not any(k["op"] == "add" and k["id"] == op["id"] for k in kept):
            continue
        kept.append(op)
    return kept
