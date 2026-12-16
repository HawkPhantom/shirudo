// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The classes of nodes some selectors tell apart, and the classes each
 * of them matches: reps and proj of Shirudo.TreeSpec.
 */

#include <errno.h>
#include <stdbool.h>
#include <string.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>

#include "tree-classes.h"
#include "util/bpm_tree.h"
#include "util/kernel_release.h"
#include "util/malloc.h"

enum { FIELD_RELEASE, FIELD_MACHINE, FIELD_BUILD_ID, FIELD_KEYS };

/* The choice of v in f, 0 for none of its values. */
static int class_choice(const struct tree_class_field *f, const char *v,
			struct tree_work *w)
{
	tree_work_take(w, (__u64)f->n_values);
	for (int i = 0; i < f->n_values; i++)
		if (!strcmp(f->values[i], v))
			return i + 1;
	return 0;
}

/*
 * Name v in f, where product is how many classes the values named so far
 * make, without the last: 0, -E2BIG or -ENOMEM.
 */
static int class_name(struct tree_class_field *f, const char *v,
		      __u64 *product, struct tree_work *w)
{
	const char **values;
	__u64 more;
	int cap;

	if (class_choice(f, v, w))
		return 0;
	more = *product / (__u64)(f->n_values + 1) * (__u64)(f->n_values + 2);
	if (more >= TREE_CLASSES_MAX)
		return -E2BIG;
	if (f->n_values == f->cap) {
		cap = f->cap ? 2 * f->cap : 4;
		values = xreallocarray(f->values, (size_t)f->cap, (size_t)cap,
				       sizeof(*values));
		if (!values)
			return -ENOMEM;
		f->values = values;
		f->cap = cap;
	}
	f->values[f->n_values++] = v;
	*product = more;
	return 0;
}

/* The field of a kconfig option or a label key, NULL past the fields. */
static struct tree_class_field *class_key(struct tree_classes *tc,
					  const char *key, bool label,
					  struct tree_work *w)
{
	struct tree_class_field *f;

	for (int i = FIELD_KEYS; i < tc->n_fields; i++) {
		f = &tc->fields[i];
		tree_work_take(w, 1);
		if (f->label == label && !strcmp(f->key, key))
			return f;
	}
	if (tc->n_fields == TREE_CLASS_FIELDS)
		return NULL;
	f = &tc->fields[tc->n_fields++];
	f->key = key;
	f->label = label;
	return f;
}

static int class_name_pairs(struct tree_classes *tc,
			    const struct tree_selector_kv *kv, int n, bool label,
			    __u64 *product, struct tree_work *w)
{
	struct tree_class_field *f;
	int ret = 0;

	for (int i = 0; !ret && i < n; i++) {
		f = class_key(tc, kv[i].key, label, w);
		if (!f)
			return -E2BIG;
		for (int j = 0; !ret && j < kv[i].n_values; j++)
			ret = class_name(f, kv[i].values[j], product, w);
	}
	return ret;
}

static int class_name_list(struct tree_class_field *f,
			   const char (*values)[TREE_STRING_MAX], int n,
			   __u64 *product, struct tree_work *w)
{
	int ret = 0;

	for (int i = 0; !ret && i < n; i++)
		ret = class_name(f, values[i], product, w);
	return ret;
}

static int class_name_selector(struct tree_classes *tc,
			       const struct tree_selector *s, __u64 *product,
			       struct tree_work *w)
{
	int ret;

	ret = class_name_list(&tc->fields[FIELD_RELEASE],
			      s->kernel_release_prefix,
			      s->n_kernel_release_prefix, product, w);
	if (!ret)
		ret = class_name_list(&tc->fields[FIELD_MACHINE],
				      s->architecture, s->n_architecture,
				      product, w);
	if (!ret)
		ret = class_name_list(&tc->fields[FIELD_BUILD_ID],
				      s->kernel_build_id, s->n_kernel_build_id,
				      product, w);
	if (!ret)
		ret = class_name_pairs(tc, s->kconfig, s->n_kconfig, false,
				       product, w);
	if (!ret)
		ret = class_name_pairs(tc, s->labels, s->n_labels, true,
				       product, w);
	return ret;
}

/* The choice of each field in each class, which counts in mixed radix. */
static int class_choices(struct tree_classes *tc, __u64 product)
{
	int radix = 1, nf = tc->n_fields;

	for (int f = 0; f < nf; f++) {
		tc->fields[f].radix = radix;
		radix *= tc->fields[f].n_values + 1;
	}
	tc->choices = xcalloc((size_t)product * (size_t)nf,
			      sizeof(*tc->choices));
	if (!tc->choices)
		return -ENOMEM;
	tc->n = (int)product + 1;
	for (int c = 0; c < (int)product; c++)
		for (int f = 0; f < nf; f++)
			tc->choices[(size_t)c * nf + f] =
				(__u16)(c / tc->fields[f].radix %
					(tc->fields[f].n_values + 1));
	return 0;
}

void tree_classes_free(struct tree_classes *tc)
{
	for (int f = 0; f < tc->n_fields; f++)
		xfree(tc->fields[f].values,
		      (size_t)tc->fields[f].cap * sizeof(*tc->fields[f].values));
	if (tc->n)
		xfree(tc->choices, (size_t)(tc->n - 1) * (size_t)tc->n_fields *
				   sizeof(*tc->choices));
	*tc = (struct tree_classes){};
}

int tree_classes_init(struct tree_classes *tc,
		      const struct tree_selector *const *sel, size_t n,
		      struct tree_work *w)
{
	__u64 product = 1;
	int ret = 0;

	*tc = (struct tree_classes){ .n_fields = FIELD_KEYS };
	for (size_t i = 0; !ret && i < n; i++) {
		ret = class_name_selector(tc, sel[i], &product, w);
		if (!ret && w->out)
			ret = -E2BIG;
	}
	if (!ret)
		ret = class_choices(tc, product);
	if (ret)
		tree_classes_free(tc);
	return ret;
}

static bool class_wildcard(const struct tree_selector *s)
{
	return !s->n_kernel_release_prefix && !s->n_kernel_build_id &&
	       !s->n_architecture && !s->n_kconfig && !s->n_labels;
}

/*
 * The choices of a field a selector takes, one byte each: those of the
 * values it lists, never the choice of none. A field it names twice
 * takes the choices both take.
 */
struct class_takes {
	bool	*takes;
	int	offset[TREE_CLASS_FIELDS];
	bool	named[TREE_CLASS_FIELDS];
	int	total;
};

static void class_take(const struct tree_classes *tc, struct class_takes *t,
		       int field, const char (*values)[TREE_STRING_MAX], int n,
		       struct tree_work *w)
{
	const struct tree_class_field *f = &tc->fields[field];
	bool *takes = &t->takes[t->offset[field]];
	int picked[TREE_MAX_SELECTOR_VALUES];
	bool in;

	for (int i = 0; i < n; i++)
		picked[i] = class_choice(f, values[i], w);
	tree_work_take(w, (__u64)f->n_values * (__u64)n);
	takes[0] = false;
	for (int d = 1; d <= f->n_values; d++) {
		in = false;
		for (int i = 0; i < n && !in; i++)
			in = picked[i] == d;
		takes[d] = in && (!t->named[field] || takes[d]);
	}
	t->named[field] = true;
}

static bool class_release_in(const char *release,
			     const struct tree_selector *s)
{
	for (int i = 0; i < s->n_kernel_release_prefix; i++)
		if (kernel_release_prefix_matches(release,
						  s->kernel_release_prefix[i]))
			return true;
	return false;
}

/* A release continues a prefix: the class of none of them is release "". */
static void class_take_release(const struct tree_classes *tc,
			       struct class_takes *t,
			       const struct tree_selector *s,
			       struct tree_work *w)
{
	const struct tree_class_field *f = &tc->fields[FIELD_RELEASE];
	bool *takes = &t->takes[t->offset[FIELD_RELEASE]];

	tree_work_take(w, (__u64)(f->n_values + 1) *
			  (__u64)s->n_kernel_release_prefix);
	for (int d = 0; d <= f->n_values; d++)
		takes[d] = class_release_in(d ? f->values[d - 1] : "", s);
	t->named[FIELD_RELEASE] = true;
}

static int class_take_pairs(const struct tree_classes *tc,
			    struct class_takes *t,
			    const struct tree_selector_kv *kv, int n,
			    bool label, struct tree_work *w)
{
	int field;

	for (int i = 0; i < n; i++) {
		for (field = FIELD_KEYS; field < tc->n_fields; field++) {
			tree_work_take(w, 1);
			if (tc->fields[field].label == label &&
			    !strcmp(tc->fields[field].key, kv[i].key))
				break;
		}
		if (field == tc->n_fields)
			return -EINVAL;
		class_take(tc, t, field, kv[i].values, kv[i].n_values, w);
	}
	return 0;
}

static int class_take_selector(const struct tree_classes *tc,
			       struct class_takes *t,
			       const struct tree_selector *s,
			       struct tree_work *w)
{
	int ret;

	if (s->n_kernel_release_prefix)
		class_take_release(tc, t, s, w);
	if (s->n_architecture)
		class_take(tc, t, FIELD_MACHINE, s->architecture,
			   s->n_architecture, w);
	if (s->n_kernel_build_id)
		class_take(tc, t, FIELD_BUILD_ID, s->kernel_build_id,
			   s->n_kernel_build_id, w);
	ret = class_take_pairs(tc, t, s->kconfig, s->n_kconfig, false, w);
	if (!ret)
		ret = class_take_pairs(tc, t, s->labels, s->n_labels, true, w);
	return ret;
}

static bool class_in(const struct tree_classes *tc,
		     const struct class_takes *t, int c)
{
	const __u16 *choice = &tc->choices[(size_t)c * tc->n_fields];

	for (int f = 0; f < tc->n_fields; f++)
		if (t->named[f] && !t->takes[t->offset[f] + choice[f]])
			return false;
	return true;
}

int tree_classes_reach(const struct tree_classes *tc,
		       const struct tree_selector *s, __u64 *reach,
		       struct tree_work *w)
{
	struct class_takes t = {};
	int ret;

	memset(reach, 0, tree_classes_words(tc) * sizeof(*reach));
	if (class_wildcard(s)) {
		for (int c = 0; c < tc->n; c++)
			reach[c / 64] |= 1ULL << (c % 64);
		return 0;
	}
	for (int f = 0; f < tc->n_fields; f++) {
		t.offset[f] = t.total;
		t.total += tc->fields[f].n_values + 1;
	}
	t.takes = xcalloc((size_t)t.total, sizeof(*t.takes));
	if (!t.takes)
		return -ENOMEM;
	ret = class_take_selector(tc, &t, s, w);
	if (!ret && tree_work_take(w, (__u64)tc->n * (__u64)tc->n_fields)) {
		for (int c = 0; c < tc->n - 1; c++)
			if (class_in(tc, &t, c))
				reach[c / 64] |= 1ULL << (c % 64);
	}
	xfree(t.takes, (size_t)t.total * sizeof(*t.takes));
	return ret;
}
