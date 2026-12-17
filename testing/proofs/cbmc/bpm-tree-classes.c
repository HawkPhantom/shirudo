// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tree_classes_init() and tree_classes_reach() of
 * tools/shirudo-build/tree-classes.c on two selectors that name LEN values
 * in all, of the release, the machine and the build ID here and of kconfig
 * options and label keys in bpm-tree-classes-keys: a field for the
 * release, the machine, the build ID and each kconfig option and label
 * key named, each value named once in its field, every choice of a value
 * or none for each field one class and no class twice, and a node of any
 * release, machine, build ID, kconfig and labels in the class of its
 * values, which a selector reaches exactly when it matches the node as
 * model_selector_matches() of bpm-tree-overlap-model.h has it.
 */

/*
 * A selector's lists hold two values of at most three bytes, and LEN
 * values name at most three keys besides the three fields.
 */
#define TREE_MAX_SELECTOR_VALUES	2
#define TREE_STRING_MAX			4
#define TREE_CLASS_FIELDS		6

#define MALLOC_INTERNAL
#define STRING_INTERNAL

#include "proof.h"
#include "../../../tools/shirudo-build/tree-classes.c"
#include "../../../util/kernel_release.c"
#include "../../../util/string.c"
#include "bpm-tree-overlap-model.h"

/*
 * Each allocation an object of HEAP_MAX bytes that ends where the request
 * does, so that a read past the request reads past the object, and an
 * xfree() of another size frees at an offset: CBMC hands an object of a
 * size it does not know, as product * n_fields is, to its array decision
 * procedure, which took 8.4 GB for tree_classes_init() of one value.
 */
#define HEAP_MAX	96

void *xcalloc(size_t nmemb, size_t size)
{
	size_t bytes;
	bool fails;

	if (check_mul_overflow(nmemb, size, &bytes) || fails)
		return NULL;
	__CPROVER_assert(bytes <= HEAP_MAX, "an allocation fits HEAP_MAX");
	return (__u8 *)__CPROVER_allocate(HEAP_MAX, 1) + HEAP_MAX - bytes;
}

/*
 * LEN values never fill the first four of a field, which are an object
 * of their own size: class_key() leaves which field it returns unknown,
 * so a value is read from the values of any field, at an offset CBMC
 * cannot fix, and in objects of 128 bytes those reads took 15 million
 * clauses.
 */
void *xreallocarray(void *ptr, size_t old_nmemb, size_t new_nmemb,
		    size_t size)
{
	bool fails;

	__CPROVER_assert(!ptr && new_nmemb == 4 && size == sizeof(char *),
			 "a field grows only from none, to four");
	if (fails)
		return NULL;
	return __CPROVER_allocate(4 * sizeof(char *), 1);
}

void xfree(void *ptr, size_t size)
{
	if (ptr)
		free((__u8 *)ptr - (__CPROVER_OBJECT_SIZE(ptr) - size));
}

/*
 * CBMC 5.95's memset() of a length it does not know, as
 * tree_classes_words() is, leaves the bytes as they were.
 */
void *memset(void *s, int c, size_t n)
{
	__u8 *d = s;

	for (size_t i = 0; i < n; i++)
		d[i] = (__u8)c;
	return s;
}

/*
 * A list holds up to two values, a release up to three bytes ("6.1") and
 * other text one, so that two prefixes nest and a release continues one
 * at a boundary or not ("6.10"). LEN values make at most 2^LEN classes.
 */
#define LIST_MAX	2
#define RELEASE_MAX	3
#define TEXT_MAX	1
#define NODE_LABELS	2
#define FIELDS_MAX	TREE_CLASS_FIELDS
#define CLASSES_MAX	(1 << LEN)

_Static_assert(FIELD_KEYS + LEN <= TREE_CLASS_FIELDS,
	       "a field for each key LEN values name");

static const char *node_kconfig_key, *node_kconfig_value;

static const char *model_kconfig(const char *key)
{
	if (!node_kconfig_key || !model_same(node_kconfig_key, key))
		return NULL;
	return node_kconfig_value;
}

static int short_list(const char (*list)[TREE_STRING_MAX], int n, int text)
{
	__CPROVER_assume(n >= 0 && n <= LIST_MAX);
	for (int i = 0; i < LIST_MAX; i++)
		__CPROVER_assume(!list[i][text]);
	return n;
}

/* A key the parser takes names one value or more. */
static int short_pairs(const struct tree_selector_kv *kv, int n)
{
	__CPROVER_assume(n >= 0 && n <= 1);
	__CPROVER_assume(!kv->key[TEXT_MAX] && (!n || kv->n_values));
	return n ? short_list(kv->values, kv->n_values, TEXT_MAX) : 0;
}

/*
 * CBMC 5.95 reads wrong bytes at an offset that depends on the data from
 * an object that starts with an array of char, as a selector and a label
 * do: each is held in one that starts with an int. Each selector and each
 * list of values is an object of its own, as a value a field holds points
 * into one of them at a place CBMC does not know, and a read there reads
 * from every byte of the object.
 */
struct held_selector {
	int			pad;
	struct tree_selector	s;
};

struct held_labels {
	int			pad;
	struct tree_kv		kv[NODE_LABELS];
};

/* A selector of short text: how many values it names. */
static int short_selector(struct tree_selector *s,
			  struct tree_selector_kv *kconfig,
			  struct tree_selector_kv *labels)
{
	s->kconfig = kconfig;
	s->labels = labels;
#ifdef CLASSES_KEYS
	s->n_kernel_release_prefix = 0;
	s->n_kernel_build_id = 0;
	s->n_architecture = 0;
#else
	s->n_kconfig = 0;
	s->n_labels = 0;
#endif
	return short_list(s->kernel_release_prefix,
			  s->n_kernel_release_prefix, RELEASE_MAX) +
	       short_list(s->kernel_build_id, s->n_kernel_build_id,
			  TEXT_MAX) +
	       short_list(s->architecture, s->n_architecture, TEXT_MAX) +
	       short_pairs(kconfig, s->n_kconfig) +
	       short_pairs(labels, s->n_labels);
}

/* The choice of v in f, 0 for none of its values or no v. */
static int model_choice(const struct tree_class_field *f, const char *v)
{
	int d = 0;

	for (int i = 0; i < LEN; i++)
		if (v && i < f->n_values && model_same(f->values[i], v))
			d = i + 1;
	return d;
}

/* The choice of the longest prefix the release continues, 0 for none. */
static int model_release_choice(const struct tree_class_field *f,
				const char *release)
{
	size_t longest = 0;
	int d = 0;

	for (int i = 0; i < LEN; i++) {
		if (i >= f->n_values ||
		    !model_prefix_matches(release, f->values[i]))
			continue;
		if (!d || strlen(f->values[i]) > longest) {
			d = i + 1;
			longest = strlen(f->values[i]);
		}
	}
	return d;
}

/* The field of a kconfig option or a label key, -1 for none. */
static int model_key_field(const struct tree_classes *tc, const char *key,
			   bool label)
{
	int field = -1;

	for (int f = FIELD_KEYS; f < FIELDS_MAX; f++)
		if (f < tc->n_fields && tc->fields[f].label == label &&
		    model_same(tc->fields[f].key, key))
			field = f;
	return field;
}

static bool list_named(const struct tree_class_field *f,
		       const char (*list)[TREE_STRING_MAX], int n)
{
	bool all = true;

	for (int i = 0; i < LIST_MAX; i++)
		if (i < n)
			all &= model_choice(f, list[i]) > 0;
	return all;
}

static bool pairs_named(const struct tree_classes *tc,
			const struct tree_selector_kv *kv, int n, bool label)
{
	int f;

	if (!n)
		return true;
	f = model_key_field(tc, kv->key, label);
	return f >= 0 && list_named(&tc->fields[f], kv->values, kv->n_values);
}

static bool selector_named(const struct tree_classes *tc,
			   const struct tree_selector *s)
{
	return list_named(&tc->fields[FIELD_RELEASE], s->kernel_release_prefix,
			  s->n_kernel_release_prefix) &&
	       list_named(&tc->fields[FIELD_MACHINE], s->architecture,
			  s->n_architecture) &&
	       list_named(&tc->fields[FIELD_BUILD_ID], s->kernel_build_id,
			  s->n_kernel_build_id) &&
	       pairs_named(tc, s->kconfig, s->n_kconfig, false) &&
	       pairs_named(tc, s->labels, s->n_labels, true);
}

static bool values_differ(const struct tree_class_field *f, int i, int j)
{
	return !model_same(f->values[i], f->values[j]);
}

static bool keys_differ(const struct tree_class_field *a,
			const struct tree_class_field *b)
{
	return a->label != b->label || !model_same(a->key, b->key);
}

static void fields_hold(const struct tree_classes *tc)
{
	__u64 product = 1;

	__CPROVER_assert(tc->n_fields >= FIELD_KEYS &&
			 tc->n_fields <= FIELDS_MAX,
			 "the three fields and one a key named");
	for (int f = 0; f < FIELDS_MAX; f++) {
		const struct tree_class_field *fi = &tc->fields[f];

		if (f >= tc->n_fields)
			break;
		__CPROVER_assert(f < FIELD_KEYS ? !fi->key : !!fi->key,
				 "a key for each field but the three");
		for (int i = 0; i < LEN; i++)
			for (int j = i + 1; j < LEN; j++)
				if (j < fi->n_values)
					__CPROVER_assert(values_differ(fi, i, j),
							 "each value once in its field");
		for (int g = f + 1; g < FIELDS_MAX; g++)
			if (f >= FIELD_KEYS && g < tc->n_fields)
				__CPROVER_assert(keys_differ(fi, &tc->fields[g]),
						 "each key once, apart from a kconfig "
						 "option and a label of its name");
		product *= (__u64)fi->n_values + 1;
	}
	__CPROVER_assert(tc->n >= 2 && (__u64)tc->n - 1 == product,
			 "a class for each choice of each field, and one "
			 "for a node uname() fails on");
}

static __u16 choice_of(const struct tree_classes *tc, int c, int f)
{
	return tc->choices[(size_t)c * (size_t)tc->n_fields + (size_t)f];
}

static void classes_hold(const struct tree_classes *tc)
{
	for (int c = 0; c < CLASSES_MAX; c++) {
		if (c >= tc->n - 1)
			break;
		for (int f = 0; f < FIELDS_MAX; f++)
			if (f < tc->n_fields)
				__CPROVER_assert(choice_of(tc, c, f) <=
						 tc->fields[f].n_values,
						 "a choice of a value or none");
		for (int d = c + 1; d < CLASSES_MAX; d++) {
			bool same = d < tc->n - 1;

			for (int f = 0; f < FIELDS_MAX; f++)
				if (same && f < tc->n_fields)
					same = choice_of(tc, c, f) ==
					       choice_of(tc, d, f);
			__CPROVER_assert(!same, "no class twice");
		}
	}
}

static bool has_class(const __u64 *set, int c)
{
	return set[c / 64] & 1ULL << (c % 64);
}

/* The class of a node, -1 for none. */
static int model_class(const struct tree_classes *tc,
		       const struct model_node *n)
{
	int want[FIELDS_MAX] = {}, class = -1;

	if (!n->uname)
		return tc->n - 1;
	want[FIELD_RELEASE] = model_release_choice(&tc->fields[FIELD_RELEASE],
						   n->release);
	want[FIELD_MACHINE] = model_choice(&tc->fields[FIELD_MACHINE],
					   n->machine);
	want[FIELD_BUILD_ID] = model_choice(&tc->fields[FIELD_BUILD_ID],
					    n->build_id);
	for (int f = FIELD_KEYS; f < FIELDS_MAX; f++) {
		const struct tree_class_field *fi = &tc->fields[f];

		if (f >= tc->n_fields)
			break;
		want[f] = model_choice(fi, fi->label ?
				       model_kv_value(n->labels, n->n_labels,
						      fi->key) :
				       model_kconfig(fi->key));
	}
	for (int c = 0; c < CLASSES_MAX; c++) {
		bool same = c < tc->n - 1;

		for (int f = 0; f < FIELDS_MAX; f++)
			if (same && f < tc->n_fields)
				same = choice_of(tc, c, f) == want[f];
		if (same)
			class = c;
	}
	return class;
}

void harness(void)
{
	char release[RELEASE_MAX + 2], machine[TEXT_MAX + 1],
	     build_id[TEXT_MAX + 1], kconfig_key[TEXT_MAX + 1],
	     kconfig_value[TEXT_MAX + 1];
	struct tree_selector_kv kconfig0, kconfig1, labels0, labels1;
	const struct tree_selector *sel[2];
	struct held_selector held0, held1;
	struct held_labels node_labels;
	struct tree_classes tc;
	struct model_node node;
	bool has_build, has_kconfig;
	struct tree_work w;
	int pick, class, ret;
	__u64 reach[1];

	__CPROVER_assume(short_selector(&held0.s, &kconfig0, &labels0) +
			 short_selector(&held1.s, &kconfig1, &labels1) <= LEN);
	sel[0] = &held0.s;
	sel[1] = &held1.s;
	w.out = false;
	ret = tree_classes_init(&tc, sel, 2, &w);
	__CPROVER_assert(ret == 0 || ret == -ENOMEM || (ret == -E2BIG && w.out),
			 "classes made, no memory, or the work run out");
	if (ret) {
		__CPROVER_assert(!tc.n && !tc.n_fields && !tc.choices,
				 "a refusal leaves no classes");
		return;
	}
	fields_hold(&tc);
	classes_hold(&tc);
	__CPROVER_assert(selector_named(&tc, sel[0]) &&
			 selector_named(&tc, sel[1]),
			 "every value a selector names in its field");

	__CPROVER_assume(pick == 0 || pick == 1);
	__CPROVER_assert(tree_classes_words(&tc) == 1, "one word of classes");
	ret = tree_classes_reach(&tc, sel[pick], reach, &w);
	__CPROVER_assert(ret == 0 || ret == -ENOMEM, "reached or no memory");
	if (!ret && !w.out) {
		__CPROVER_assume(!release[RELEASE_MAX + 1] && !machine[TEXT_MAX] &&
				 !build_id[TEXT_MAX] && !kconfig_key[TEXT_MAX] &&
				 !kconfig_value[TEXT_MAX]);
		for (int i = 0; i < NODE_LABELS; i++)
			__CPROVER_assume(!node_labels.kv[i].key[TEXT_MAX] &&
					 !node_labels.kv[i].value[TEXT_MAX]);
		node.release = release;
		node.machine = machine;
		node.build_id = has_build ? build_id : NULL;
		node.labels = node_labels.kv;
		__CPROVER_assume(node.n_labels >= 0 &&
				 node.n_labels <= NODE_LABELS);
		node_kconfig_key = has_kconfig ? kconfig_key : NULL;
		node_kconfig_value = kconfig_value;
		class = model_class(&tc, &node);
		__CPROVER_assert(class >= 0, "a class for every node");
		__CPROVER_assert(class < 0 || has_class(reach, class) ==
				 model_selector_matches(&node, sel[pick]),
				 "the selector reaches the class of the "
				 "nodes it matches, and no other");
		__CPROVER_assert(!(reach[0] >> (tc.n % 64)),
				 "no class past the last");
	}
	tree_classes_free(&tc);
}
