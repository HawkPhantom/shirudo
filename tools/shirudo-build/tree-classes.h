/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The classes of nodes the selectors of a upatch tree's operations tell
 * apart, which bpm tree merge decides a union on.
 */

#ifndef SHIRUDO_BUILD_TREE_CLASSES_H
#define SHIRUDO_BUILD_TREE_CLASSES_H

#include <stdbool.h>
#include <stddef.h>

#include <shirudo/compiler.h>
#include <shirudo/types.h>

struct tree_selector;

/* The most classes the selectors may tell apart. */
#define TREE_CLASSES_MAX	4096

/*
 * The fields of a class: release, machine, build ID and a key each. A
 * proof sets it lower: CBMC's cost grows with the table.
 */
#ifndef TREE_CLASS_FIELDS
#define TREE_CLASS_FIELDS	16
#endif

/*
 * What a union may still do, in strings or classes compared. Once out,
 * a step takes nothing and answers what costs the least.
 */
struct tree_work {
	__u64	left;
	bool	out;
};

static inline bool tree_work_take(struct tree_work *w, __u64 n)
{
	if (w->out || n > w->left) {
		w->out = true;
		return false;
	}
	w->left -= n;
	return true;
}

struct tree_class_field {
	/* The kconfig option or label key, NULL for the three fields. */
	const char	*key;
	bool		label;
	/* The values the selectors name: value i is choice i + 1. */
	const char	**values;
	int		n_values;
	int		cap;
	/* How many classes one step of this field's choice is. */
	int		radix;
};

/*
 * A class takes, for the kernel release, the machine, the build ID and
 * each kconfig option and label key the selectors name, one value they
 * name or none of them, where the release is the longest prefix it
 * continues. Every selector matches every node of a class or none. The
 * last class, n - 1, holds the nodes uname() fails on, which only the
 * wildcard matches.
 */
struct tree_classes {
	struct tree_class_field	fields[TREE_CLASS_FIELDS];
	int			n_fields;
	int			n;
	/* The choice of each field in each class but the last. */
	__u16			*choices;
};

/*
 * The classes of the n selectors at sel, which have to outlive tc: 0,
 * -E2BIG for more than TREE_CLASSES_MAX, or -ENOMEM. Each string
 * compared takes one from w, which tells the caller when it ran out.
 */
int tree_classes_init(struct tree_classes *tc,
		      const struct tree_selector *const *sel, size_t n,
		      struct tree_work *w) __must_check;
void tree_classes_free(struct tree_classes *tc);

/* The words of a set of the classes of tc, one bit a class. */
static inline size_t tree_classes_words(const struct tree_classes *tc)
{
	return ((size_t)tc->n + 63) / 64;
}

/*
 * The classes s matches, into the tree_classes_words() at reach, where s
 * is one of the selectors tc was made from: 0 or -ENOMEM. Each string
 * and class compared takes one from w.
 */
int tree_classes_reach(const struct tree_classes *tc,
		       const struct tree_selector *s, __u64 *reach,
		       struct tree_work *w) __must_check;

#endif /* SHIRUDO_BUILD_TREE_CLASSES_H */
