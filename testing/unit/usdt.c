// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <shirudo/byteorder.h>
#include <shirudo/string.h>

#include "util/usdt.h"
#include "unit.h"

static struct usdt_spec parse_ok(__u16 machine, const char *args)
{
	struct usdt_spec spec = {};

	EXPECT_EQ(usdt_parse_args(machine, args, strlen(args), &spec), 0);
	return spec;
}

static int parse(__u16 machine, const char *args)
{
	struct usdt_spec spec = {};

	return usdt_parse_args(machine, args, strlen(args), &spec);
}

static void x86_args_of_each_form_are_read(void)
{
	struct usdt_spec s = parse_ok(USDT_EM_X86_64, "-4@%esi 8@-24(%rbp) 8@(%rsp) 2@$-71 "
						 "1@-96(%rbp,%rax,8) 8@(%r12,%r15)");

	ASSERT_EQ(s.nr_args, 6);
	EXPECT_EQ(s.args[0].type, USDT_ARG_REG);
	EXPECT_EQ(s.args[0].reg, USDT_X86_RSI);
	EXPECT_EQ(s.args[0].size, 4);
	EXPECT_TRUE(s.args[0].is_signed);
	EXPECT_EQ(s.args[1].type, USDT_ARG_REG_DEREF);
	EXPECT_EQ(s.args[1].reg, USDT_X86_RBP);
	EXPECT_EQ(s.args[1].val_off, -24);
	EXPECT_FALSE(s.args[1].is_signed);
	EXPECT_EQ(s.args[2].type, USDT_ARG_REG_DEREF);
	EXPECT_EQ(s.args[2].reg, USDT_X86_RSP);
	EXPECT_EQ(s.args[2].val_off, 0);
	EXPECT_EQ(s.args[3].type, USDT_ARG_CONST);
	EXPECT_EQ(s.args[3].val_off, -71);
	EXPECT_EQ(s.args[3].size, 2);
	EXPECT_EQ(s.args[4].type, USDT_ARG_SIB);
	EXPECT_EQ(s.args[4].reg, USDT_X86_RBP);
	EXPECT_EQ(s.args[4].idx_reg, USDT_X86_RAX);
	EXPECT_EQ(s.args[4].scale_shift, 3);
	EXPECT_EQ(s.args[4].val_off, -96);
	EXPECT_EQ(s.args[5].type, USDT_ARG_SIB);
	EXPECT_EQ(s.args[5].reg, USDT_X86_R12);
	EXPECT_EQ(s.args[5].idx_reg, USDT_X86_R15);
	EXPECT_EQ(s.args[5].scale_shift, 0);
}

static void x86_register_names_of_each_width_are_one_register(void)
{
	EXPECT_EQ(parse_ok(USDT_EM_X86_64, "8@%rdx").args[0].reg, USDT_X86_RDX);
	EXPECT_EQ(parse_ok(USDT_EM_X86_64, "4@%edx").args[0].reg, USDT_X86_RDX);
	EXPECT_EQ(parse_ok(USDT_EM_X86_64, "2@%dx").args[0].reg, USDT_X86_RDX);
	EXPECT_EQ(parse_ok(USDT_EM_X86_64, "1@%dl").args[0].reg, USDT_X86_RDX);
	EXPECT_EQ(parse_ok(USDT_EM_X86_64, "4@%r9d").args[0].reg, USDT_X86_R9);
	EXPECT_EQ(parse_ok(USDT_EM_X86_64, "8@%rip").args[0].reg, USDT_X86_RIP);
}

static void arm64_args_of_each_form_are_read(void)
{
	struct usdt_spec s = parse_ok(USDT_EM_AARCH64, "-4@[sp, 96] 8@[x2] -8@x4 4@5 8@sp");

	ASSERT_EQ(s.nr_args, 5);
	EXPECT_EQ(s.args[0].type, USDT_ARG_REG_DEREF);
	EXPECT_EQ(s.args[0].reg, USDT_ARM64_SP);
	EXPECT_EQ(s.args[0].val_off, 96);
	EXPECT_TRUE(s.args[0].is_signed);
	EXPECT_EQ(s.args[1].type, USDT_ARG_REG_DEREF);
	EXPECT_EQ(s.args[1].reg, 2);
	EXPECT_EQ(s.args[2].type, USDT_ARG_REG);
	EXPECT_EQ(s.args[2].reg, 4);
	EXPECT_EQ(s.args[3].type, USDT_ARG_CONST);
	EXPECT_EQ(s.args[3].val_off, 5);
	EXPECT_EQ(s.args[4].type, USDT_ARG_REG);
	EXPECT_EQ(s.args[4].reg, USDT_ARM64_SP);
}

static void riscv_args_of_each_form_are_read(void)
{
	struct usdt_spec s = parse_ok(USDT_EM_RISCV, "-8@-88(s0) 4@5 -8@a1 8@t6");

	ASSERT_EQ(s.nr_args, 4);
	EXPECT_EQ(s.args[0].type, USDT_ARG_REG_DEREF);
	EXPECT_EQ(s.args[0].reg, 8);
	EXPECT_EQ(s.args[0].val_off, -88);
	EXPECT_EQ(s.args[1].type, USDT_ARG_CONST);
	EXPECT_EQ(s.args[2].type, USDT_ARG_REG);
	EXPECT_EQ(s.args[2].reg, 11);
	EXPECT_EQ(s.args[3].reg, 31);
}

static void a_probe_without_arguments_has_none(void)
{
	EXPECT_EQ(parse_ok(USDT_EM_X86_64, "").nr_args, 0);
	EXPECT_EQ(parse_ok(USDT_EM_AARCH64, "  ").nr_args, 0);
}

static void malformed_arguments_are_refused(void)
{
	EXPECT_EQ(parse(USDT_EM_X86_64, "3@%eax"), -EINVAL);
	EXPECT_EQ(parse(USDT_EM_X86_64, "4%eax"), -EINVAL);
	EXPECT_EQ(parse(USDT_EM_X86_64, "4@"), -EINVAL);
	EXPECT_EQ(parse(USDT_EM_X86_64, "4@(%rax"), -EINVAL);
	EXPECT_EQ(parse(USDT_EM_X86_64, "4@(%rax,%rbx,3)"), -EINVAL);
	EXPECT_EQ(parse(USDT_EM_X86_64, "4@$"), -EINVAL);
	EXPECT_EQ(parse(USDT_EM_X86_64, "4@%xmm0"), -EOPNOTSUPP);
	EXPECT_EQ(parse(USDT_EM_AARCH64, "4@[sp, 96"), -EINVAL);
	EXPECT_EQ(parse(USDT_EM_AARCH64, "4@x31"), -EOPNOTSUPP);
	EXPECT_EQ(parse(USDT_EM_AARCH64, "4@w1"), -EOPNOTSUPP);
	EXPECT_EQ(parse(USDT_EM_RISCV, "4@zero"), -EOPNOTSUPP);
	EXPECT_EQ(parse(USDT_EM_RISCV, "4@8(a0"), -EINVAL);
	EXPECT_EQ(parse(EM_PPC64, "4@5"), -EOPNOTSUPP);
}

static void more_than_twelve_arguments_are_refused(void)
{
	EXPECT_EQ(parse_ok(USDT_EM_X86_64, "1@$1 1@$2 1@$3 1@$4 1@$5 1@$6 "
				      "1@$7 1@$8 1@$9 1@$10 1@$11 1@$12").nr_args, 12);
	EXPECT_EQ(parse(USDT_EM_X86_64, "1@$1 1@$2 1@$3 1@$4 1@$5 1@$6 "
				   "1@$7 1@$8 1@$9 1@$10 1@$11 1@$12 1@$13"), -E2BIG);
}

static void every_register_parsed_is_valid_for_its_machine(void)
{
	EXPECT_TRUE(usdt_reg_valid(USDT_EM_X86_64, USDT_X86_R15));
	EXPECT_FALSE(usdt_reg_valid(USDT_EM_X86_64, USDT_X86_NR_REGS));
	EXPECT_TRUE(usdt_reg_valid(USDT_EM_AARCH64, USDT_ARM64_SP));
	EXPECT_FALSE(usdt_reg_valid(USDT_EM_AARCH64, USDT_ARM64_NR_REGS));
	EXPECT_FALSE(usdt_reg_valid(USDT_EM_RISCV, 0));
	EXPECT_TRUE(usdt_reg_valid(USDT_EM_RISCV, 31));
	EXPECT_FALSE(usdt_reg_valid(EM_PPC64, 0));
}

/*
 * A small x86-64 ELF: a text segment at TEXT_VADDR mapped from file
 * offset TEXT_OFF, a data segment at DATA_VADDR from DATA_OFF, and the
 * section headers libelf needs to find the notes by name.
 */
#define TEXT_VADDR	0x401000u
#define TEXT_OFF	0x1000u
#define DATA_VADDR	0x403000u
#define DATA_OFF	0x2000u
#define SEG_SIZE	0x1000u
#define IMAGE_SIZE	0x4000u

struct note_spec {
	const char	*provider;
	const char	*name;
	const char	*args;
	__u64		loc;
	__u64		base;
	__u64		sema;
};

struct image {
	__u8	buf[IMAGE_SIZE];
	size_t	notes_off;
	size_t	notes_len;
};

static size_t align4(size_t n)
{
	return (n + 3) & ~(size_t)3;
}

static void put_addr(__u8 *p, __u64 addr)
{
	__le64 v = cpu_to_le64(addr);

	memcpy(p, &v, sizeof(v));
}

static void put_note(struct image *im, const struct note_spec *n)
{
	__u8 *p = im->buf + im->notes_off + im->notes_len;
	size_t plen = strlen(n->provider) + 1, nlen = strlen(n->name) + 1;
	size_t alen = strlen(n->args) + 1;
	__u32 descsz = (__u32)(24 + plen + nlen + alen);
	Elf64_Nhdr nh = { .n_namesz = sizeof("stapsdt"), .n_descsz = descsz, .n_type = 3 };

	memcpy(p, &nh, sizeof(nh));
	memcpy(p + sizeof(nh), "stapsdt", sizeof("stapsdt"));
	p += sizeof(nh) + align4(sizeof("stapsdt"));
	put_addr(p, n->loc);
	put_addr(p + 8, n->base);
	put_addr(p + 16, n->sema);
	memcpy(p + 24, n->provider, plen);
	memcpy(p + 24 + plen, n->name, nlen);
	memcpy(p + 24 + plen + nlen, n->args, alen);
	im->notes_len += sizeof(nh) + align4(sizeof("stapsdt")) + align4(descsz);
}

struct fixture {
	struct unit_tmpdir	dir;
	char			path[PATH_MAX];
};

/* Writes the image with notes in a directory of its own under TMPDIR. */
static void write_image(struct fixture *fx, const struct note_spec *notes, size_t nr,
			bool with_base)
{
	static const char shstr[] = "\0.note.stapsdt\0.note.gnu.build-id\0.stapsdt.base\0.shstrtab";
	static struct image im;
	Elf64_Ehdr *eh = (Elf64_Ehdr *)im.buf;
	Elf64_Phdr *ph = (Elf64_Phdr *)(im.buf + sizeof(*eh));
	size_t shstr_off = 0x300, bid_off = 0x380, sh_off = 0x3000;
	Elf64_Shdr *sh = (Elf64_Shdr *)(im.buf + sh_off);
	Elf64_Nhdr bid = { .n_namesz = 4, .n_descsz = 20, .n_type = NT_GNU_BUILD_ID };
	char cwd[PATH_MAX];
	size_t i;
	int fd;

	memset(&im, 0, sizeof(im));
	memcpy(eh->e_ident, ELFMAG, SELFMAG);
	eh->e_ident[EI_CLASS] = ELFCLASS64;
	eh->e_ident[EI_DATA] = ELFDATA2LSB;
	eh->e_ident[EI_VERSION] = EV_CURRENT;
	eh->e_type = ET_EXEC;
	eh->e_machine = USDT_EM_X86_64;
	eh->e_version = EV_CURRENT;
	eh->e_phoff = sizeof(*eh);
	eh->e_shoff = sh_off;
	eh->e_ehsize = sizeof(*eh);
	eh->e_phentsize = sizeof(*ph);
	eh->e_phnum = 2;
	eh->e_shentsize = sizeof(*sh);
	eh->e_shnum = 5;
	eh->e_shstrndx = 4;
	ph[0] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R | PF_X, .p_offset = TEXT_OFF,
			      .p_vaddr = TEXT_VADDR, .p_filesz = SEG_SIZE, .p_memsz = SEG_SIZE };
	ph[1] = (Elf64_Phdr){ .p_type = PT_LOAD, .p_flags = PF_R | PF_W, .p_offset = DATA_OFF,
			      .p_vaddr = DATA_VADDR, .p_filesz = SEG_SIZE, .p_memsz = SEG_SIZE };

	im.notes_off = 0x100;
	for (i = 0; i < nr; i++)
		put_note(&im, &notes[i]);
	memcpy(im.buf + shstr_off, shstr, sizeof(shstr));
	memcpy(im.buf + bid_off, &bid, sizeof(bid));
	memcpy(im.buf + bid_off + sizeof(bid), "GNU", 4);
	memset(im.buf + bid_off + sizeof(bid) + 4, 0xab, 20);

	sh[1] = (Elf64_Shdr){ .sh_name = 1, .sh_type = SHT_NOTE, .sh_offset = im.notes_off,
			      .sh_size = im.notes_len, .sh_addralign = 4 };
	sh[2] = (Elf64_Shdr){ .sh_name = 15, .sh_type = SHT_NOTE, .sh_offset = bid_off,
			      .sh_size = sizeof(bid) + 4 + 20, .sh_addralign = 4 };
	if (with_base)
		sh[3] = (Elf64_Shdr){ .sh_name = 34, .sh_type = SHT_PROGBITS,
				      .sh_addr = TEXT_VADDR + 0x800, .sh_offset = TEXT_OFF + 0x800,
				      .sh_size = 1 };
	sh[4] = (Elf64_Shdr){ .sh_name = 48, .sh_type = SHT_STRTAB, .sh_offset = shstr_off,
			      .sh_size = sizeof(shstr) };

	unit_tmpdir_enter(&fx->dir, "usdt");
	ASSERT_TRUE(getcwd(cwd, sizeof(cwd)));
	ASSERT_TRUE(strsprintf(fx->path, sizeof(fx->path), "%s/elf", cwd) > 0);
	fd = open("elf", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	ASSERT_TRUE(fd >= 0);
	ASSERT_EQ(write(fd, im.buf, sizeof(im.buf)), (ssize_t)sizeof(im.buf));
	close(fd);
}

static void remove_image(struct fixture *fx)
{
	EXPECT_EQ(unlink("elf"), 0);
	unit_tmpdir_leave(&fx->dir);
}

static void sites_resolve_to_file_offsets_in_order(void)
{
	const struct note_spec notes[] = {
		{ "app", "req", "8@%rdi", TEXT_VADDR + 0x40, 0, DATA_VADDR + 0x10 },
		{ "app", "other", "", TEXT_VADDR + 0x50, 0, 0 },
		{ "app", "req", "-4@%esi 8@$3", TEXT_VADDR + 0x20, 0, DATA_VADDR + 0x10 },
	};
	struct usdt_target t;
	struct fixture fx;

	write_image(&fx, notes, ARRAY_SIZE(notes), false);
	ASSERT_EQ(usdt_target_resolve(fx.path, "app", "req", &t), 0);
	EXPECT_EQ(t.machine, USDT_EM_X86_64);
	EXPECT_EQ(t.build_id_len, 20);
	ASSERT_EQ(t.nr_sites, 2);
	EXPECT_UEQ(t.sites[0].offset, TEXT_OFF + 0x20);
	EXPECT_UEQ(t.sites[0].ref_ctr_offset, DATA_OFF + 0x10);
	EXPECT_EQ(t.sites[0].spec.nr_args, 2);
	EXPECT_UEQ(t.sites[1].offset, TEXT_OFF + 0x40);
	EXPECT_EQ(t.sites[1].spec.nr_args, 1);
	usdt_target_free(&t);
	remove_image(&fx);
}

static void a_site_without_semaphore_has_no_counter(void)
{
	const struct note_spec notes[] = {
		{ "app", "other", "", TEXT_VADDR + 0x50, 0, 0 },
	};
	struct usdt_target t;
	struct fixture fx;

	write_image(&fx, notes, ARRAY_SIZE(notes), false);
	ASSERT_EQ(usdt_target_resolve(fx.path, "app", "other", &t), 0);
	ASSERT_EQ(t.nr_sites, 1);
	EXPECT_UEQ(t.sites[0].ref_ctr_offset, 0);
	EXPECT_EQ(t.sites[0].spec.nr_args, 0);
	usdt_target_free(&t);
	remove_image(&fx);
}

/* The note keeps the link-time base, .stapsdt.base moved by 0x100. */
static void a_prelinked_site_moves_with_the_base_section(void)
{
	const struct note_spec notes[] = {
		{ "app", "req", "", TEXT_VADDR + 0x40, TEXT_VADDR + 0x700, 0 },
	};
	struct usdt_target t;
	struct fixture fx;

	write_image(&fx, notes, ARRAY_SIZE(notes), true);
	ASSERT_EQ(usdt_target_resolve(fx.path, "app", "req", &t), 0);
	ASSERT_EQ(t.nr_sites, 1);
	EXPECT_UEQ(t.sites[0].offset, TEXT_OFF + 0x140);
	usdt_target_free(&t);
	remove_image(&fx);
}

static int resolve_one(const struct note_spec *note, const char *name)
{
	struct usdt_target t;
	struct fixture fx;
	int ret;

	write_image(&fx, note, 1, false);
	ret = usdt_target_resolve(fx.path, "app", name, &t);
	if (!ret)
		usdt_target_free(&t);
	remove_image(&fx);
	return ret;
}

static void sites_outside_their_segments_are_refused(void)
{
	const struct note_spec in_data = { "app", "req", "", DATA_VADDR + 0x40, 0, 0 };
	const struct note_spec unmapped = { "app", "req", "", 0x10, 0, 0 };
	const struct note_spec sema_in_text = {
		"app", "req", "", TEXT_VADDR + 0x40, 0, TEXT_VADDR + 0x80
	};

	EXPECT_EQ(resolve_one(&in_data, "req"), -ERANGE);
	EXPECT_EQ(resolve_one(&unmapped, "req"), -ERANGE);
	EXPECT_EQ(resolve_one(&sema_in_text, "req"), -ERANGE);
}

static void a_missing_probe_or_a_bad_spec_is_refused(void)
{
	const struct note_spec ok = { "app", "req", "", TEXT_VADDR, 0, 0 };
	const struct note_spec bad = { "app", "req", "4@%xmm1", TEXT_VADDR, 0, 0 };
	const struct note_spec twice[] = {
		{ "app", "req", "", TEXT_VADDR, 0, 0 },
		{ "app", "req", "", TEXT_VADDR, 0, 0 },
	};
	struct usdt_target t;
	struct fixture fx;

	EXPECT_EQ(resolve_one(&ok, "nope"), -ENOENT);
	EXPECT_EQ(resolve_one(&bad, "req"), -EOPNOTSUPP);
	write_image(&fx, twice, ARRAY_SIZE(twice), false);
	EXPECT_EQ(usdt_target_resolve(fx.path, "app", "req", &t), -EEXIST);
	remove_image(&fx);
	EXPECT_EQ(usdt_target_resolve("relative", "app", "req", &t), -EINVAL);
	EXPECT_EQ(usdt_target_resolve("/nonexistent/usdt", "app", "req", &t), -ENOENT);
}

static const struct unit_case cases[] = {
	UNIT_CASE(x86_args_of_each_form_are_read),
	UNIT_CASE(x86_register_names_of_each_width_are_one_register),
	UNIT_CASE(arm64_args_of_each_form_are_read),
	UNIT_CASE(riscv_args_of_each_form_are_read),
	UNIT_CASE(a_probe_without_arguments_has_none),
	UNIT_CASE(malformed_arguments_are_refused),
	UNIT_CASE(more_than_twelve_arguments_are_refused),
	UNIT_CASE(every_register_parsed_is_valid_for_its_machine),
	UNIT_CASE(sites_resolve_to_file_offsets_in_order),
	UNIT_CASE(a_site_without_semaphore_has_no_counter),
	UNIT_CASE(a_prelinked_site_moves_with_the_base_section),
	UNIT_CASE(sites_outside_their_segments_are_refused),
	UNIT_CASE(a_missing_probe_or_a_bad_spec_is_refused),
	{}
};

UNIT_SUITE(usdt, cases);
