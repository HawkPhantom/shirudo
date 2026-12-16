// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * tree_union_plan() on sources and a merged tree made of the input, three
 * bytes an operation, held on nodes of every kind its selectors tell apart
 * to the union Shirudo.TreeClass states: what it refuses, what its steps
 * leave each node and which syncs they stop, in either order of sources.
 */

#include <errno.h>
#include <stdlib.h>

#include "fuzz.h"

#include <shirudo/string.h>

#include "bpm_tree.h"
#include "kernel_release.h"
#include "malloc.h"
#include "tools/shirudo-build/tree-merge.h"

#define SOURCES_MAX	3
#define OPS_MAX		24
#define NAMES		2
/* Twelve labels give a name 2^12 classes, more than the union takes. */
#define WIDE_KEYS	12
/* The bits of an operation's three bytes that make its selector. */
#define SELECTORS	(1 << 14)

#define P1 "sha256:1111111111111111111111111111111111111111111111111111111111111111"
#define P2 "sha256:2222222222222222222222222222222222222222222222222222222222222222"
#define BUILD_ID "0123456789abcdef0123456789abcdef01234567"

static const char *const names[NAMES] = { "x", "y" };
static const char *const prefixes[] = { "6.1", "6.1.5", "6.10", "7" };
static const char *const machines[] = { "x86_64", "aarch64" };
static const char *const kconfigs[] = { "y", "m", "n" };
static const char *const sites[] = { "a", "b" };

/*
 * What a node can be: a release for each set of those prefixes one
 * matches, each machine named and another, and so on, NULL for none: a
 * kconfig that cannot be read, a label not set.
 */
static const char *const releases[] = {
	"6.1.2", "6.1.5", "6.10.1", "7.0", "5.4",
};

static const char *const node_machines[] = { "x86_64", "aarch64", "riscv64" };
static const char *const node_builds[] = { BUILD_ID, NULL };
static const char *const node_kconfigs[] = { "y", "m", "n", NULL };
static const char *const node_sites[] = { "a", "b", NULL };
static const char *const node_tiers[] = { "web", NULL };

/* Each of those, and one node uname() fails on, the last. */
#define N_NODES		(5 * 3 * 2 * 4 * 3 * 2 * 2 + 1)
#define NODE_WORDS	((N_NODES + 63) / 64)

struct node {
	const char	*release;
	const char	*machine;
	const char	*build_id;
	const char	*kconfig;
	const char	*site;
	const char	*tier;
	/* Labels k0 to k11 all "1". */
	bool		wide;
};

/* The operations of a source or of the merged tree, as the oracle reads them. */
struct run {
	struct tree_publication	pub;
	__u8			name[OPS_MAX];
	bool			add[OPS_MAX];
	/* 1 for P1, 2 for P2. */
	__u8			payload[OPS_MAX];
	bool			wide[OPS_MAX];
	const __u64		*nodes[OPS_MAX];
};

/* A part of a source's block of a name: its nodes, and what each holds. */
struct part {
	__u64	nodes[NODE_WORDS];
	__u8	leaves[N_NODES];
};

/* An operation a node runs: one of the merged tree's, or a step. */
struct event {
	bool		add;
	__u8		payload;
	const __u64	*nodes;
};

static struct node nodes[N_NODES];
static struct run runs[SOURCES_MAX + 1];
static struct part parts[OPS_MAX];
/* The nodes of each selector, once node_matches() has gone through them. */
static __u64 selector_nodes[SELECTORS][NODE_WORDS];
static bool selector_known[SELECTORS];

/* A source's operations, or for -1 the merged tree's. */
static struct run *run_of(int source)
{
	return &runs[source < 0 ? SOURCES_MAX : source];
}

static int digit(int *i, int base)
{
	int d = *i % base;

	*i /= base;
	return d;
}

int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	for (int n = 0; n < N_NODES - 1; n++) {
		int i = n;

		nodes[n].wide = digit(&i, 2);
		nodes[n].tier = node_tiers[digit(&i, 2)];
		nodes[n].site = node_sites[digit(&i, 3)];
		nodes[n].kconfig = node_kconfigs[digit(&i, 4)];
		nodes[n].build_id = node_builds[digit(&i, 2)];
		nodes[n].machine = node_machines[digit(&i, 3)];
		nodes[n].release = releases[i];
	}
	return 0;
}

static bool has_node(const __u64 *set, int n)
{
	return set[n / 64] & 1ULL << (n % 64);
}

static bool share_a_node(const __u64 *a, const __u64 *b)
{
	for (int w = 0; w < NODE_WORDS; w++) {
		if (a[w] & b[w])
			return true;
	}
	return false;
}

static bool one_of(const char (*values)[TREE_STRING_MAX], int n,
		   const char *value)
{
	for (int i = 0; value && i < n; i++) {
		if (!strcmp(values[i], value))
			return true;
	}
	return false;
}

static const char *label_of(const struct node *node, const char *key)
{
	if (!strcmp(key, "site"))
		return node->site;
	if (!strcmp(key, "tier"))
		return node->tier;
	return node->wide ? "1" : NULL;
}

static bool release_matches(const struct node *node,
			    const struct tree_selector *s)
{
	for (int i = 0; i < s->n_kernel_release_prefix; i++) {
		if (kernel_release_prefix_matches(node->release,
						  s->kernel_release_prefix[i]))
			return true;
	}
	return !s->n_kernel_release_prefix;
}

/*
 * The rule of the Beefile page, which tree_selector_matches() follows on
 * the running node: an empty selector matches every node, any other one
 * a node that matches one value of each key it names.
 */
static bool node_matches(const struct node *node,
			 const struct tree_selector *s)
{
	if (!s->n_kernel_release_prefix && !s->n_kernel_build_id &&
	    !s->n_architecture && !s->n_kconfig && !s->n_labels)
		return true;
	if (!node->release || !release_matches(node, s))
		return false;
	if (s->n_kernel_build_id &&
	    !one_of(s->kernel_build_id, s->n_kernel_build_id, node->build_id))
		return false;
	if (s->n_architecture &&
	    !one_of(s->architecture, s->n_architecture, node->machine))
		return false;
	for (int i = 0; i < s->n_kconfig; i++) {
		if (!one_of(s->kconfig[i].values, s->kconfig[i].n_values,
			    node->kconfig))
			return false;
	}
	for (int i = 0; i < s->n_labels; i++) {
		if (!one_of(s->labels[i].values, s->labels[i].n_values,
			    label_of(node, s->labels[i].key)))
			return false;
	}
	return true;
}

static void set(char *dst, size_t cap, const char *src)
{
	if (strscpy(dst, src, cap) < 0)
		abort();
}

static struct tree_selector_kv *pair(struct tree_selector_kv **kvs, int *n,
				     int max, const char *key)
{
	struct tree_selector_kv *kv;

	if (tree_selector_kv_add(kvs, n, max, &kv))
		abort();
	set(kv->key, sizeof(kv->key), key);
	return kv;
}

static void value(struct tree_selector_kv *kv, const char *v)
{
	set(kv->values[kv->n_values], sizeof(kv->values[0]), v);
	kv->n_values++;
}

static bool wide(const __u8 *b)
{
	return b[0] >> 5 == 7;
}

/*
 * b[0]: bit 2 a delete, bit 3 P2, bit 4 name y, bits 5 to 7 all set the
 * twelve labels. b[1]: four release prefixes, two machines, the build ID,
 * tier web. b[2]: kconfig y, m and n, sites a and b.
 */
static void selector_of(struct tree_selector *s, const __u8 *b)
{
	struct tree_selector_kv *kv;
	char key[8];

	for (size_t i = 0; i < ARRAY_SIZE(prefixes); i++) {
		if (b[1] >> i & 1)
			set(s->kernel_release_prefix[s->n_kernel_release_prefix++],
			    TREE_STRING_MAX, prefixes[i]);
	}
	for (size_t i = 0; i < ARRAY_SIZE(machines); i++) {
		if (b[1] >> (4 + i) & 1)
			set(s->architecture[s->n_architecture++],
			    TREE_STRING_MAX, machines[i]);
	}
	if (b[1] & 0x40)
		set(s->kernel_build_id[s->n_kernel_build_id++],
		    TREE_STRING_MAX, BUILD_ID);
	if (b[2] & 7) {
		kv = pair(&s->kconfig, &s->n_kconfig, TREE_MAX_KCONFIG,
			  "CONFIG_X");
		for (size_t i = 0; i < ARRAY_SIZE(kconfigs); i++) {
			if (b[2] >> i & 1)
				value(kv, kconfigs[i]);
		}
	}
	if (b[2] >> 3 & 3) {
		kv = pair(&s->labels, &s->n_labels, TREE_MAX_LABELS, "site");
		for (size_t i = 0; i < ARRAY_SIZE(sites); i++) {
			if (b[2] >> (3 + i) & 1)
				value(kv, sites[i]);
		}
	}
	if (b[1] & 0x80)
		value(pair(&s->labels, &s->n_labels, TREE_MAX_LABELS, "tier"),
		      "web");
	for (int k = 0; wide(b) && k < WIDE_KEYS; k++) {
		if (strsprintf(key, sizeof(key), "k%d", k) < 0)
			abort();
		value(pair(&s->labels, &s->n_labels, TREE_MAX_LABELS, key),
		      "1");
	}
}

static const __u64 *nodes_of(const struct tree_selector *s, const __u8 *b)
{
	int code = b[1] | (b[2] & 0x1f) << 8;

	if (wide(b))
		code |= 1 << 13;

	if (!selector_known[code]) {
		for (int n = 0; n < N_NODES; n++) {
			if (node_matches(&nodes[n], s))
				selector_nodes[code][n / 64] |= 1ULL << (n % 64);
		}
		selector_known[code] = true;
	}
	return selector_nodes[code];
}

static void take(struct run *run, const __u8 *b)
{
	struct tree_operation *op = xcalloc(1, sizeof(*op));
	int i = run->pub.n_operations;

	if (!op)
		abort();
	run->name[i] = b[0] >> 4 & 1;
	run->add[i] = !(b[0] & 4);
	run->payload[i] = b[0] & 8 ? 2 : 1;
	run->wide[i] = wide(b);
	op->seq = i + 1;
	set(op->op, sizeof(op->op), run->add[i] ? "add" : "delete");
	set(op->id, sizeof(op->id), names[run->name[i]]);
	set(op->artifact.payload_sha256, sizeof(op->artifact.payload_sha256),
	    run->payload[i] == 2 ? P2 : P1);
	selector_of(&op->selector, b);
	run->nodes[i] = nodes_of(&op->selector, b);
	if (tree_publication_append(&run->pub, op))
		abort();
	tree_selector_free(&op->selector);
	xfree(op, sizeof(*op));
}

/* What a node holds after operation i of the run: its payload, or 0. */
static __u8 leaves(const struct run *run, int i)
{
	return run->add[i] ? run->payload[i] : 0;
}

/*
 * A node's sync stops at an add over another payload and at a delete of
 * another payload than the one it holds. What the node holds after an add
 * or a delete of payload, or -1 where it stops.
 */
static int follow(int held, bool add, __u8 payload)
{
	if (held < 0 || (held && held != payload))
		return -1;
	return add ? payload : 0;
}

/* Whether the run's operations of name stop the sync of a node. */
static bool run_stops(const struct run *run, int name)
{
	for (int n = 0; n < N_NODES; n++) {
		int held = 0;

		for (int i = 0; i < run->pub.n_operations; i++) {
			if (run->name[i] == name && has_node(run->nodes[i], n))
				held = follow(held, run->add[i],
					      run->payload[i]);
		}
		if (held < 0)
			return true;
	}
	return false;
}

static int close_part(const struct run *run, const int *ops, int n_ops,
		      int n_parts)
{
	struct part *p = &parts[n_parts];

	memset(p, 0, sizeof(*p));
	for (int j = 0; j < n_ops; j++) {
		for (int w = 0; w < NODE_WORDS; w++)
			p->nodes[w] |= run->nodes[ops[j]][w];
		for (int n = 0; n < N_NODES; n++) {
			if (has_node(run->nodes[ops[j]], n))
				p->leaves[n] = leaves(run, ops[j]);
		}
	}
	return n_parts + 1;
}

/*
 * The parts of a source's operations of name, by the definitions of
 * Shirudo.TreeClass on the nodes: without a delete that finds nothing to
 * unload on every node it reaches, cut where no node is reached on both
 * sides.
 */
static int parts_of(const struct run *run, int name, int n_parts)
{
	__u64 before[NODE_WORDS] = {}, after[NODE_WORDS];
	int kept[OPS_MAX], n_kept = 0, from = 0;
	__u8 held[N_NODES] = {};
	bool idle;

	for (int i = 0; i < run->pub.n_operations; i++) {
		if (run->name[i] != name)
			continue;
		idle = !run->add[i];
		for (int n = 0; idle && n < N_NODES; n++)
			idle = !has_node(run->nodes[i], n) || !held[n];
		if (idle)
			continue;
		for (int n = 0; n < N_NODES; n++) {
			if (has_node(run->nodes[i], n))
				held[n] = leaves(run, i);
		}
		kept[n_kept++] = i;
	}
	for (int j = 0; j < n_kept; j++) {
		memset(after, 0, sizeof(after));
		for (int w = 0; w < NODE_WORDS; w++) {
			before[w] |= run->nodes[kept[j]][w];
			for (int k = j + 1; k < n_kept; k++)
				after[w] |= run->nodes[kept[k]][w];
		}
		if (share_a_node(before, after))
			continue;
		n_parts = close_part(run, &kept[from], j + 1 - from, n_parts);
		from = j + 1;
		memset(before, 0, sizeof(before));
	}
	return n_parts;
}

static bool parts_alike(const struct part *a, const struct part *b)
{
	if (memcmp(a->nodes, b->nodes, sizeof(a->nodes)))
		return false;
	for (int n = 0; n < N_NODES; n++) {
		if (has_node(a->nodes, n) && a->leaves[n] != b->leaves[n])
			return false;
	}
	return true;
}

/* The tree IDs of the sources, one of the six orders of a, b and c. */
static const char *tree_id(int order, int k)
{
	static const char *const ids[6][SOURCES_MAX] = {
		{ "a", "b", "c" }, { "a", "c", "b" }, { "b", "a", "c" },
		{ "b", "c", "a" }, { "c", "a", "b" }, { "c", "b", "a" },
	};

	return ids[order][k];
}

struct oracle {
	int	n_sources;
	int	order;
	/* The sources by the order of their tree ID. */
	int	by_rank[SOURCES_MAX];
	bool	defined[NAMES];
	/* A selector of the name has the twelve labels. */
	bool	wide[NAMES];
	/* A source or the merged tree stops the sync of a node at the name. */
	bool	stops[NAMES];
	/* What a node holds of each name in the union, if defined. */
	__u8	want[NAMES][N_NODES];
};

/*
 * unionOfNameB_defined: the union of a name is refused exactly when two
 * parts of its sources share a node and do not reach the same nodes and
 * leave each the same. Where it is defined, a node holds what the first
 * part that reaches it leaves it, or nothing.
 */
static void oracle_of_name(struct oracle *o, int name)
{
	int n_parts = 0;

	for (int r = 0; r < o->n_sources; r++) {
		const struct run *run = run_of(o->by_rank[r]);

		n_parts = parts_of(run, name, n_parts);
		for (int i = 0; i < run->pub.n_operations; i++)
			o->wide[name] |= run->name[i] == name && run->wide[i];
		o->stops[name] |= run_stops(run, name);
	}
	o->stops[name] |= run_stops(run_of(-1), name);
	o->defined[name] = true;
	for (int i = 0; i < n_parts; i++) {
		for (int j = i + 1; j < n_parts; j++) {
			if (share_a_node(parts[i].nodes, parts[j].nodes) &&
			    !parts_alike(&parts[i], &parts[j]))
				o->defined[name] = false;
		}
	}
	for (int n = 0; n < N_NODES; n++) {
		for (int i = n_parts; i-- > 0;) {
			if (has_node(parts[i].nodes, n))
				o->want[name][n] = parts[i].leaves[n];
		}
	}
}

/* The event of a step: a source's operation, or a delete of a held add. */
static struct event step_event(const struct oracle *o,
			       const struct tree_union_step *s, int *name)
{
	const struct run *run = run_of(s->source);

	if (s->source < -1 || s->source >= o->n_sources || s->index < 0 ||
	    s->index >= run->pub.n_operations ||
	    (s->source < 0 && !run->add[s->index]))
		abort();
	*name = run->name[s->index];
	return (struct event){
		s->source >= 0 && run->add[s->index], run->payload[s->index],
		run->nodes[s->index],
	};
}

/*
 * A node of each kind runs the merged tree's operations of a name, then
 * the steps of it: the last that reaches the node leaves it what the
 * union holds, and its sync stops only where a source or the merged tree
 * stops it.
 */
static void steps_hold(const struct oracle *o,
		       const struct tree_union_plan *plan)
{
	struct event events[NAMES][OPS_MAX + 3 * OPS_MAX];
	const struct run *held = run_of(-1);
	int n_events[NAMES] = {}, name;
	struct event e;

	if (plan->n_steps > 3 * OPS_MAX)
		abort();
	for (int i = 0; i < held->pub.n_operations; i++) {
		name = held->name[i];
		events[name][n_events[name]++] = (struct event){
			held->add[i], held->payload[i], held->nodes[i],
		};
	}
	for (size_t i = 0; i < plan->n_steps; i++) {
		e = step_event(o, &plan->steps[i], &name);
		events[name][n_events[name]++] = e;
	}
	for (name = 0; name < NAMES; name++) {
		for (int n = 0; n < N_NODES; n++) {
			int last = 0, sync = 0;

			for (int i = 0; i < n_events[name]; i++) {
				e = events[name][i];
				if (!has_node(e.nodes, n))
					continue;
				last = e.add ? e.payload : 0;
				sync = follow(sync, e.add, e.payload);
			}
			if (last != o->want[name][n] ||
			    (sync < 0 && !o->stops[name]))
				abort();
		}
	}
}

static void plan_of(const struct oracle *o, bool reverse,
		    struct tree_union_plan *plan, struct tree_union_clash *clash,
		    int *ret)
{
	struct tree_publication states[SOURCES_MAX];
	struct tree_merge *merge = xcalloc(1, sizeof(*merge));
	char endpoint[64];

	if (!merge)
		abort();
	for (int i = 0; i < o->n_sources; i++) {
		int k = reverse ? o->n_sources - 1 - i : i;

		if (strsprintf(endpoint, sizeof(endpoint),
			       "oci://registry.example/%s",
			       tree_id(o->order, k)) < 0 ||
		    tree_merge_add_source(merge, endpoint, tree_id(o->order, k)))
			abort();
		states[i] = runs[k].pub;
	}
	*ret = tree_union_plan(merge, states, &run_of(-1)->pub, plan, clash);
	if (*ret && *ret != -EEXIST)
		abort();
	xfree(merge, sizeof(*merge));
}

/* The tree ID of the source a step or a clash names; "-" for held. */
static const char *named(const struct oracle *o, bool reverse, int source)
{
	if (source < 0)
		return "-";
	if (source >= o->n_sources)
		abort();
	return tree_id(o->order,
		       reverse ? o->n_sources - 1 - source : source);
}

/* Naming the sources the other way round changes nothing. */
static void same_either_way(const struct oracle *o,
			    const struct tree_union_plan *plan,
			    const struct tree_union_clash *clash, int ret)
{
	struct tree_union_clash back_clash = {};
	struct tree_union_plan back;
	int back_ret;

	plan_of(o, true, &back, &back_clash, &back_ret);
	if (back_ret != ret)
		abort();
	if (ret) {
		if (strcmp(named(o, false, clash->source_a),
			   named(o, true, back_clash.source_a)) ||
		    strcmp(named(o, false, clash->source_b),
			   named(o, true, back_clash.source_b)) ||
		    clash->index_a != back_clash.index_a ||
		    clash->index_b != back_clash.index_b)
			abort();
		return;
	}
	if (back.n_steps != plan->n_steps)
		abort();
	for (size_t i = 0; i < plan->n_steps; i++) {
		if (strcmp(named(o, false, plan->steps[i].source),
			   named(o, true, back.steps[i].source)) ||
		    plan->steps[i].index != back.steps[i].index)
			abort();
	}
	tree_union_plan_free(&back);
}

static int rank_of(const struct oracle *o, int source)
{
	for (int r = 0; r < o->n_sources; r++) {
		if (o->by_rank[r] == source)
			return r;
	}
	abort();
}

/*
 * A refusal names an operation of two sources, the lower tree ID first,
 * of the first name in order whose union is not defined. On classes,
 * where no selector of the name has the twelve labels, the two share a
 * node; past them the union compares operations and refuses more.
 */
static void clash_holds(const struct oracle *o,
			const struct tree_union_clash *c)
{
	const struct run *a, *b;
	int name;

	if (c->source_a < 0 || c->source_a >= o->n_sources ||
	    c->source_b < 0 || c->source_b >= o->n_sources)
		abort();
	a = run_of(c->source_a);
	b = run_of(c->source_b);
	if (c->index_a < 0 || c->index_a >= a->pub.n_operations ||
	    c->index_b < 0 || c->index_b >= b->pub.n_operations ||
	    rank_of(o, c->source_a) >= rank_of(o, c->source_b))
		abort();
	name = a->name[c->index_a];
	if (b->name[c->index_b] != name)
		abort();
	for (int i = 0; i < name; i++) {
		if (!o->defined[i])
			abort();
	}
	if (o->wide[name])
		return;
	if (o->defined[name] ||
	    !share_a_node(a->nodes[c->index_a], b->nodes[c->index_b]))
		abort();
}

/* How many of the sources' tree IDs sort before that of source k. */
static int rank_in(const struct oracle *o, int k)
{
	int below = 0;

	for (int j = 0; j < o->n_sources; j++)
		below += strcmp(tree_id(o->order, j), tree_id(o->order, k)) < 0;
	return below;
}

/*
 * Byte 0: bits 0 and 1 one source more, bit 2 a merged tree that holds
 * operations, bits 3 to 7 the order of the tree IDs. Then three bytes an
 * operation, its bits 0 and 1 the source, or the merged tree past them.
 */
int LLVMFuzzerTestOneInput(const __u8 *data, size_t size)
{
	struct tree_union_clash clash = {};
	struct tree_union_plan plan;
	struct oracle o = {};
	int targets, ret;

	if (!size)
		return 0;
	o.n_sources = 1 + data[0] % 4 % SOURCES_MAX;
	o.order = (data[0] >> 3) % 6;
	targets = o.n_sources + (data[0] >> 2 & 1);
	memset(runs, 0, sizeof(runs));
	for (size_t at = 1; at + 3 <= size && at < 1 + 3 * OPS_MAX; at += 3) {
		int k = (data[at] & 3) % targets;

		take(run_of(k == o.n_sources ? -1 : k), &data[at]);
	}
	for (int k = 0; k < o.n_sources; k++)
		o.by_rank[rank_in(&o, k)] = k;
	for (int name = 0; name < NAMES; name++)
		oracle_of_name(&o, name);
	plan_of(&o, false, &plan, &clash, &ret);
	if (ret) {
		clash_holds(&o, &clash);
	} else {
		for (int name = 0; name < NAMES; name++) {
			if (!o.defined[name])
				abort();
		}
		steps_hold(&o, &plan);
	}
	same_either_way(&o, &plan, &clash, ret);
	if (!ret)
		tree_union_plan_free(&plan);
	for (int k = 0; k <= SOURCES_MAX; k++)
		tree_publication_free(&runs[k].pub);
	return 0;
}
