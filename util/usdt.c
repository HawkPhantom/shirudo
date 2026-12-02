// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * USDT probe sites of an ELF binary, read from its .note.stapsdt notes,
 * and the argument specs their notes carry.
 */

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "elf_target.h"
#include "malloc.h"
#include "usdt.h"

BUILD_BUG_ON(USDT_EM_X86_64 != EM_X86_64);
BUILD_BUG_ON(USDT_EM_AARCH64 != EM_AARCH64);
BUILD_BUG_ON(USDT_EM_RISCV != EM_RISCV);

#define USDT_NOTE_SECTION	".note.stapsdt"
#define USDT_BASE_SECTION	".stapsdt.base"
#define USDT_NOTE_NAME		"stapsdt"
#define USDT_NOTE_TYPE		3u

/* A span of the argument string, at s for len bytes. */
struct span {
	const char	*s;
	size_t		len;
};

static bool span_eat(struct span *sp, char c)
{
	if (!sp->len || sp->s[0] != c)
		return false;
	sp->s++;
	sp->len--;
	return true;
}

static bool span_eat_last(struct span *sp, char c)
{
	if (!sp->len || sp->s[sp->len - 1] != c)
		return false;
	sp->len--;
	return true;
}

static void span_trim(struct span *sp)
{
	while (sp->len && (sp->s[0] == ' ' || sp->s[0] == '\t'))
		span_eat(sp, sp->s[0]);
	while (sp->len && (sp->s[sp->len - 1] == ' ' || sp->s[sp->len - 1] == '\t'))
		sp->len--;
}

/* Cuts sp at the first c: what precedes it in head, what follows in sp. */
static bool span_cut(struct span *sp, char c, struct span *head)
{
	const char *at = memchr(sp->s, c, sp->len);

	if (!at)
		return false;
	head->s = sp->s;
	head->len = (size_t)(at - sp->s);
	sp->len -= head->len + 1;
	sp->s = at + 1;
	return true;
}

static int span_s64(struct span sp, __s64 *out)
{
	span_trim(&sp);
	return parse_s64(sp.s, sp.len, INT64_MIN, INT64_MAX, out) ? -EINVAL : 0;
}

static bool span_is_number(struct span sp)
{
	return sp.len && (sp.s[0] == '-' || digits(sp.s, sp.len));
}

static int x86_reg(struct span name, __u8 *reg)
{
	static const char * const names[USDT_X86_NR_REGS][4] = {
		[USDT_X86_RIP] = { "rip", "eip" },
		[USDT_X86_RAX] = { "rax", "eax", "ax", "al" },
		[USDT_X86_RBX] = { "rbx", "ebx", "bx", "bl" },
		[USDT_X86_RCX] = { "rcx", "ecx", "cx", "cl" },
		[USDT_X86_RDX] = { "rdx", "edx", "dx", "dl" },
		[USDT_X86_RSI] = { "rsi", "esi", "si", "sil" },
		[USDT_X86_RDI] = { "rdi", "edi", "di", "dil" },
		[USDT_X86_RBP] = { "rbp", "ebp", "bp", "bpl" },
		[USDT_X86_RSP] = { "rsp", "esp", "sp", "spl" },
		[USDT_X86_R8] = { "r8", "r8d", "r8w", "r8b" },
		[USDT_X86_R9] = { "r9", "r9d", "r9w", "r9b" },
		[USDT_X86_R10] = { "r10", "r10d", "r10w", "r10b" },
		[USDT_X86_R11] = { "r11", "r11d", "r11w", "r11b" },
		[USDT_X86_R12] = { "r12", "r12d", "r12w", "r12b" },
		[USDT_X86_R13] = { "r13", "r13d", "r13w", "r13b" },
		[USDT_X86_R14] = { "r14", "r14d", "r14w", "r14b" },
		[USDT_X86_R15] = { "r15", "r15d", "r15w", "r15b" },
	};
	size_t i, j;

	span_trim(&name);
	if (!span_eat(&name, '%'))
		return -EINVAL;
	for (i = 0; i < ARRAY_SIZE(names); i++) {
		for (j = 0; j < ARRAY_SIZE(names[i]) && names[i][j]; j++) {
			if (span_equals_str(name.s, name.len, names[i][j])) {
				*reg = (__u8)i;
				return 0;
			}
		}
	}
	return -EOPNOTSUPP;
}

static int x86_scale_shift(struct span scale, __u8 *shift)
{
	__s64 v;

	if (span_s64(scale, &v))
		return -EINVAL;
	switch (v) {
	case 1: *shift = 0; return 0;
	case 2: *shift = 1; return 0;
	case 4: *shift = 2; return 0;
	case 8: *shift = 3; return 0;
	default: return -EINVAL;
	}
}

/*
 * "(%base)" with an optional offset before it, or the scale-index-base
 * "(%base,%index[,scale])".
 */
static int x86_memory(struct span op, struct usdt_arg *arg)
{
	struct span disp, base, idx;
	int ret;

	if (!span_cut(&op, '(', &disp) || !span_eat_last(&op, ')'))
		return -EINVAL;
	arg->val_off = 0;
	if (disp.len && span_s64(disp, &arg->val_off))
		return -EINVAL;
	if (!span_cut(&op, ',', &base)) {
		arg->type = USDT_ARG_REG_DEREF;
		return x86_reg(op, &arg->reg);
	}
	arg->type = USDT_ARG_SIB;
	ret = x86_reg(base, &arg->reg);
	if (ret)
		return ret;
	if (!span_cut(&op, ',', &idx))
		return x86_reg(op, &arg->idx_reg);
	ret = x86_reg(idx, &arg->idx_reg);
	return ret ?: x86_scale_shift(op, &arg->scale_shift);
}

static int x86_operand(struct span op, struct usdt_arg *arg)
{
	if (span_eat(&op, '$')) {
		arg->type = USDT_ARG_CONST;
		return span_s64(op, &arg->val_off);
	}
	if (op.len && op.s[0] == '%') {
		arg->type = USDT_ARG_REG;
		return x86_reg(op, &arg->reg);
	}
	return x86_memory(op, arg);
}

static int arm64_reg(struct span name, __u8 *reg)
{
	__u64 n;

	span_trim(&name);
	if (span_equals(name.s, name.len, "sp")) {
		*reg = USDT_ARM64_SP;
		return 0;
	}
	if (!span_eat(&name, 'x') ||
	    parse_u64(name.s, name.len, USDT_ARM64_SP - 1, &n))
		return -EOPNOTSUPP;
	*reg = (__u8)n;
	return 0;
}

/* "[reg]" or "[reg, offset]", a constant, or a register. */
static int arm64_operand(struct span op, struct usdt_arg *arg)
{
	struct span base;

	if (span_eat(&op, '[')) {
		if (!span_eat_last(&op, ']'))
			return -EINVAL;
		arg->type = USDT_ARG_REG_DEREF;
		arg->val_off = 0;
		if (!span_cut(&op, ',', &base))
			return arm64_reg(op, &arg->reg);
		if (span_s64(op, &arg->val_off))
			return -EINVAL;
		return arm64_reg(base, &arg->reg);
	}
	if (span_is_number(op)) {
		arg->type = USDT_ARG_CONST;
		return span_s64(op, &arg->val_off);
	}
	arg->type = USDT_ARG_REG;
	return arm64_reg(op, &arg->reg);
}

static int riscv_reg(struct span name, __u8 *reg)
{
	static const char * const names[USDT_RISCV_NR_REGS] = {
		[1] = "ra", [2] = "sp", [3] = "gp", [4] = "tp",
		[5] = "t0", [6] = "t1", [7] = "t2",
		[8] = "s0", [9] = "s1",
		[10] = "a0", [11] = "a1", [12] = "a2", [13] = "a3",
		[14] = "a4", [15] = "a5", [16] = "a6", [17] = "a7",
		[18] = "s2", [19] = "s3", [20] = "s4", [21] = "s5",
		[22] = "s6", [23] = "s7", [24] = "s8", [25] = "s9",
		[26] = "s10", [27] = "s11",
		[28] = "t3", [29] = "t4", [30] = "t5", [31] = "t6",
	};
	size_t i;

	span_trim(&name);
	for (i = 1; i < ARRAY_SIZE(names); i++) {
		if (span_equals_str(name.s, name.len, names[i])) {
			*reg = (__u8)i;
			return 0;
		}
	}
	return -EOPNOTSUPP;
}

/* "offset(reg)", a constant, or a register. */
static int riscv_operand(struct span op, struct usdt_arg *arg)
{
	struct span disp;

	if (span_cut(&op, '(', &disp)) {
		if (!span_eat_last(&op, ')') || span_s64(disp, &arg->val_off))
			return -EINVAL;
		arg->type = USDT_ARG_REG_DEREF;
		return riscv_reg(op, &arg->reg);
	}
	if (span_is_number(op)) {
		arg->type = USDT_ARG_CONST;
		return span_s64(op, &arg->val_off);
	}
	arg->type = USDT_ARG_REG;
	return riscv_reg(op, &arg->reg);
}

static int parse_arg(__u16 machine, struct span tok, struct usdt_arg *arg)
{
	struct span size;
	__s64 bytes;

	memset(arg, 0, sizeof(*arg));
	if (!span_cut(&tok, '@', &size) || span_s64(size, &bytes))
		return -EINVAL;
	arg->is_signed = bytes < 0;
	if (bytes < 0)
		bytes = -bytes;
	if (bytes != 1 && bytes != 2 && bytes != 4 && bytes != 8)
		return -EINVAL;
	arg->size = (__u8)bytes;
	switch (machine) {
	case USDT_EM_X86_64:
		return x86_operand(tok, arg);
	case USDT_EM_AARCH64:
		return arm64_operand(tok, arg);
	case USDT_EM_RISCV:
		return riscv_operand(tok, arg);
	default:
		return -EOPNOTSUPP;
	}
}

/*
 * The next argument from *pos on: a run up to a blank outside brackets,
 * as arm64 writes "-4@[sp, 96]".
 */
static bool next_arg(const char *args, size_t len, size_t *pos, struct span *tok)
{
	size_t i = *pos, depth = 0;

	while (i < len && (args[i] == ' ' || args[i] == '\t'))
		i++;
	if (i == len)
		return false;
	tok->s = args + i;
	for (; i < len; i++) {
		if (args[i] == '[')
			depth++;
		else if (args[i] == ']' && depth)
			depth--;
		else if (!depth && (args[i] == ' ' || args[i] == '\t'))
			break;
	}
	tok->len = (size_t)(args + i - tok->s);
	*pos = i;
	return true;
}

int usdt_parse_args(__u16 machine, const char *args, size_t len, struct usdt_spec *out)
{
	struct usdt_spec spec = {};
	struct span tok;
	size_t pos = 0;
	int ret;

	if (!usdt_machine_supported(machine))
		return -EOPNOTSUPP;
	while (next_arg(args, len, &pos, &tok)) {
		if (spec.nr_args == USDT_ARGS_MAX)
			return -E2BIG;
		ret = parse_arg(machine, tok, &spec.args[spec.nr_args]);
		if (ret)
			return ret;
		spec.nr_args++;
	}
	*out = spec;
	return 0;
}

/* The fields of one stapsdt note, the strings within the note's bytes. */
struct usdt_note {
	__u64		loc;
	__u64		base;
	__u64		sema;
	const char	*provider;
	const char	*name;
	const char	*args;
	size_t		args_len;
};

/*
 * Three 64-bit addresses, then the provider, name and argument strings,
 * each terminated within the note.
 */
static int parse_note(const __u8 *desc, size_t len, struct usdt_note *note)
{
	const char *s = (const char *)desc + 3 * sizeof(__u64);
	const char *end = (const char *)desc + len;
	const char *nul;

	if (len < 3 * sizeof(__u64) + 3)
		return -EINVAL;
	note->loc = get_le64(desc);
	note->base = get_le64(desc + sizeof(__u64));
	note->sema = get_le64(desc + 2 * sizeof(__u64));
	note->provider = s;
	nul = memchr(s, '\0', (size_t)(end - s));
	if (!nul || nul + 1 == end)
		return -EINVAL;
	note->name = nul + 1;
	nul = memchr(note->name, '\0', (size_t)(end - note->name));
	if (!nul || nul == note->name || nul + 1 == end)
		return -EINVAL;
	note->args = nul + 1;
	nul = memchr(note->args, '\0', (size_t)(end - note->args));
	if (!nul)
		return -EINVAL;
	note->args_len = (size_t)(nul - note->args);
	return 0;
}

/* The file offset of vaddr where a PT_LOAD segment maps it from the file. */
static int vaddr_to_offset(Elf *elf, __u64 vaddr, bool exec, __u64 *offset)
{
	size_t i, phnum;

	if (elf_getphdrnum(elf, &phnum))
		return -EINVAL;
	for (i = 0; i < phnum; i++) {
		GElf_Phdr phdr;

		if (!gelf_getphdr(elf, (int)i, &phdr))
			return -EINVAL;
		if (phdr.p_type != PT_LOAD || vaddr < phdr.p_vaddr ||
		    vaddr - phdr.p_vaddr >= phdr.p_filesz)
			continue;
		if (!!(phdr.p_flags & PF_X) != exec)
			return -ERANGE;
		*offset = vaddr - phdr.p_vaddr + phdr.p_offset;
		return 0;
	}
	return -ERANGE;
}

static Elf_Scn *section_by_name(Elf *elf, const char *want, GElf_Shdr *shdr)
{
	Elf_Scn *scn = NULL;
	size_t shstrndx;

	if (elf_getshdrstrndx(elf, &shstrndx))
		return NULL;
	while ((scn = elf_nextscn(elf, scn)) != NULL) {
		const char *name;

		if (!gelf_getshdr(scn, shdr))
			return NULL;
		name = elf_strptr(elf, shstrndx, shdr->sh_name);
		if (name && !strcmp(name, want))
			return scn;
	}
	return NULL;
}

struct usdt_walk {
	Elf		*elf;
	const char	*provider;
	const char	*name;
	__u64		base_addr;	/* .stapsdt.base as linked, 0 without */
	__u16		machine;
	struct usdt_site *sites;
	__u32		nr_sites;
	__u32		cap;
};

static int walk_add_site(struct usdt_walk *w, const struct usdt_site *site)
{
	struct usdt_site *grown;
	__u32 cap;

	if (w->nr_sites == w->cap) {
		if (w->cap == UPATCH_UPROBE_OFFSETS_MAX)
			return -E2BIG;
		cap = w->cap ? min(w->cap * 2, UPATCH_UPROBE_OFFSETS_MAX) : 4;
		grown = xreallocarray(w->sites, w->cap, cap, sizeof(*w->sites));
		if (!grown)
			return -ENOMEM;
		w->sites = grown;
		w->cap = cap;
	}
	w->sites[w->nr_sites++] = *site;
	return 0;
}

static int walk_note(struct usdt_walk *w, const struct usdt_note *note)
{
	struct usdt_site site = {};
	__u64 loc = note->loc;
	int ret;

	if (strcmp(note->provider, w->provider) || strcmp(note->name, w->name))
		return 0;
	/*
	 * prelink moves the sections but leaves the notes, which are not
	 * allocated: the note's base against .stapsdt.base gives the move.
	 */
	if (w->base_addr && note->base)
		loc += w->base_addr - note->base;
	ret = vaddr_to_offset(w->elf, loc, true, &site.offset);
	if (ret)
		return ret;
	if (note->sema) {
		ret = vaddr_to_offset(w->elf, note->sema, false, &site.ref_ctr_offset);
		if (ret)
			return ret;
	}
	ret = usdt_parse_args(w->machine, note->args, note->args_len, &site.spec);
	return ret ?: walk_add_site(w, &site);
}

static int walk_notes(struct usdt_walk *w, Elf_Data *data)
{
	const __u8 *buf = data->d_buf;
	size_t off = 0, next;

	while (off < data->d_size) {
		struct usdt_note note;
		size_t name_off, desc_off;
		GElf_Nhdr nhdr;
		int ret;

		next = gelf_getnote(data, off, &nhdr, &name_off, &desc_off);
		if (!next || next <= off)
			return -EINVAL;
		off = next;
		if (nhdr.n_type != USDT_NOTE_TYPE || nhdr.n_namesz != sizeof(USDT_NOTE_NAME) ||
		    memcmp(buf + name_off, USDT_NOTE_NAME, sizeof(USDT_NOTE_NAME)))
			continue;
		if (desc_off > data->d_size || nhdr.n_descsz > data->d_size - desc_off)
			return -EINVAL;
		ret = parse_note(buf + desc_off, nhdr.n_descsz, &note);
		if (!ret)
			ret = walk_note(w, &note);
		if (ret)
			return ret;
	}
	return 0;
}

static int site_cmp(const void *a, const void *b)
{
	const struct usdt_site *sa = a, *sb = b;

	return sa->offset > sb->offset ? 1 : sa->offset < sb->offset ? -1 : 0;
}

/* The sites of w by ascending offset; two notes at one site are refused. */
static int walk_finish(struct usdt_walk *w)
{
	__u32 i;

	if (!w->nr_sites)
		return -ENOENT;
	qsort(w->sites, w->nr_sites, sizeof(*w->sites), site_cmp);
	for (i = 1; i < w->nr_sites; i++)
		if (w->sites[i].offset == w->sites[i - 1].offset)
			return -EEXIST;
	return 0;
}

static int resolve_elf(Elf *elf, struct usdt_walk *w)
{
	GElf_Shdr shdr;
	GElf_Ehdr ehdr;
	Elf_Data *data = NULL;
	Elf_Scn *scn;
	int ret;

	if (elf_kind(elf) != ELF_K_ELF || !gelf_getehdr(elf, &ehdr))
		return -EINVAL;
	/* The notes are read as little-endian 64-bit addresses. */
	if (ehdr.e_ident[EI_CLASS] != ELFCLASS64 || ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
	    !usdt_machine_supported(ehdr.e_machine))
		return -EOPNOTSUPP;
	w->machine = ehdr.e_machine;
	if (section_by_name(elf, USDT_BASE_SECTION, &shdr))
		w->base_addr = shdr.sh_addr;
	scn = section_by_name(elf, USDT_NOTE_SECTION, &shdr);
	if (!scn || shdr.sh_type != SHT_NOTE)
		return -ENOENT;
	while ((data = elf_getdata(scn, data)) != NULL) {
		ret = walk_notes(w, data);
		if (ret)
			return ret;
	}
	return walk_finish(w);
}

int usdt_target_resolve(const char *path, const char *provider, const char *name,
			struct usdt_target *out)
{
	struct usdt_walk w = { .provider = provider, .name = name };
	int fd, ret;

	if (!path || path[0] != '/' || !provider || !provider[0] || !name || !name[0] || !out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	if (elf_version(EV_CURRENT) == EV_NONE)
		return -EINVAL;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	ret = elf_build_id_fd(fd, out->build_id, &out->build_id_len);
	if (!ret) {
		w.elf = elf_begin(fd, ELF_C_READ, NULL);
		ret = w.elf ? resolve_elf(w.elf, &w) : -EINVAL;
		if (w.elf)
			elf_end(w.elf);
	}
	close(fd);
	if (ret) {
		xfree(w.sites, (size_t)w.cap * sizeof(*w.sites));
		memset(out, 0, sizeof(*out));
		return ret;
	}
	out->machine = w.machine;
	out->sites = w.sites;
	out->nr_sites = w.nr_sites;
	out->sites_cap = w.cap;
	return 0;
}

void usdt_target_free(struct usdt_target *target)
{
	if (!target)
		return;
	xfree(target->sites, (size_t)target->sites_cap * sizeof(*target->sites));
	memset(target, 0, sizeof(*target));
}
