// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This file is a downstream extension and NOT affiliated, endorsed by,
 * or maintained by the official KernelSU developers.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */

// selinux_hide's list, hand-rolled hazard pointers via C11 atomics

#ifndef __KSU_H_SELINUX_HIDE
#define __KSU_H_SELINUX_HIDE

void ksu_selinux_hide_init();
void ksu_selinux_hide_exit();

static int sepol_expected_argc(u32 cmd);

// flex array
struct ksu_hide_buf {
	size_t len;
	char data[];
} __attribute__((aligned(sizeof(size_t))));

// types
// :type1:\0:type2:\0:type3:\0
static struct ksu_hide_buf *ksu_hide_type_list __read_mostly = nullptr;

// rules
// :src1:\0:tgt1:\0:src2:\0:tgt2:\0:src3:\0:tgt3:\0
static struct ksu_hide_buf *ksu_hide_rule_list __read_mostly = nullptr;

static DEFINE_MUTEX(selinux_hide_list_mutex);

static struct ksu_hide_buf *__percpu *ksu_selinux_hide_hazptr_slot __read_mostly = nullptr;

static inline void ksu_selinux_hide_alloc_hazptr_slot(void)
{
	ksu_selinux_hide_hazptr_slot = alloc_percpu(struct ksu_hide_buf *);

	// asshole assert nofail.
	if (!ksu_selinux_hide_hazptr_slot) {
		__builtin_trap();
		__builtin_unreachable();
	}

	unsigned int cpu;
	for_each_possible_cpu(cpu) {
		struct ksu_hide_buf **slot = per_cpu_ptr(ksu_selinux_hide_hazptr_slot, cpu);
		pr_info("selinux_hide: hazptr_slot: 0x%lx cpu: %u \n", (uintptr_t)slot, cpu );
	}
}

// NOTE: can ret null on uninitialized state
static inline struct ksu_hide_buf *ksu_selinux_hide_get_buf(struct ksu_hide_buf **g_buf)
{
	// reader has to pin its own slot
	preempt_disable();
	struct ksu_hide_buf **slot = this_cpu_ptr(ksu_selinux_hide_hazptr_slot);
	struct ksu_hide_buf *buf;

check_buf:
	buf = __atomic_load_n(g_buf, __ATOMIC_ACQUIRE);
	__atomic_store_n(slot, buf, __ATOMIC_RELEASE);

	if (buf != __atomic_load_n(g_buf, __ATOMIC_ACQUIRE))
		goto check_buf;

	return buf;
}

static inline void ksu_selinux_hide_put_buf(struct ksu_hide_buf **unused)
{
	struct ksu_hide_buf **slot = this_cpu_ptr(ksu_selinux_hide_hazptr_slot);
	__atomic_store_n(slot, NULL, __ATOMIC_RELEASE);
	
	preempt_enable();
}

static inline void ksu_selinux_hide_hazptr_free(struct ksu_hide_buf *old_ptr)
{
	if (!old_ptr)
		return;

	// acquire it on ALL cpus!
	// only free it once ALL slots say that their slot no longer contains old ptr
	unsigned int cpu;
	for_each_possible_cpu(cpu) {
		struct ksu_hide_buf **slot = per_cpu_ptr(ksu_selinux_hide_hazptr_slot, cpu);
		while (__atomic_load_n(slot, __ATOMIC_ACQUIRE) == old_ptr)
			cpu_relax();
	}

	kfree(old_ptr);
}

static noinline void ksu_add_shit_to_list(u32 cmd, const char *args[])
{
	if (!args || !args[0])
		return;

	guarded_mutex_lock(&selinux_hide_list_mutex);

	int argc = sepol_expected_argc(cmd);

	if (cmd == KSU_SEPOLICY_CMD_TYPE || cmd == KSU_SEPOLICY_CMD_TYPE_ATTR || cmd == KSU_SEPOLICY_CMD_TYPE_STATE || cmd == KSU_SEPOLICY_CMD_ATTR) {
		
		const char *name = args[0];
		size_t needed_len = strlen(name) + 3; // :type:\0

		if (!ksu_hide_type_list)
			goto skip_type_dup_check;

		// anti duplicate
		size_t offset = 0;
		while (ksu_hide_type_list->len > offset) {
			const char *current_type = ksu_hide_type_list->data + offset;

			char tmp_buf[64];
			snprintf(tmp_buf, sizeof(tmp_buf), ":%s:", name);

			if (!strcmp(current_type, tmp_buf))
				return;

			offset = offset + strlen(current_type) + 1;
		}

	skip_type_dup_check:;
		size_t old_len = (ksu_hide_type_list) ? ksu_hide_type_list->len : 0;
		size_t new_total_len = old_len + needed_len;

		struct ksu_hide_buf *new_ptr = kmalloc(sizeof(*new_ptr) + new_total_len, GFP_KERNEL | __GFP_NOFAIL);
		new_ptr->len = new_total_len;

		if (ksu_hide_type_list && old_len > 0)
			memcpy(new_ptr->data, ksu_hide_type_list->data, old_len);

		char *w_ptr = new_ptr->data + old_len;
		sprintf(w_ptr, ":%s:", name);

		struct ksu_hide_buf *old_ptr = __atomic_exchange_n(&ksu_hide_type_list, new_ptr, __ATOMIC_ACQ_REL);
		ksu_selinux_hide_hazptr_free(old_ptr);

		pr_info("selinux_hide: tracking type: %s\n", w_ptr);


	} else if (argc >= 2) {

		if (!args[1])
			return;

		const char *src = args[0];
		const char *tgt = args[1];

		size_t src_needed = strlen(src) + 3; // :src:\0
		size_t tgt_needed = strlen(tgt) + 3; // :tgt:\0
		size_t needed_len = src_needed + tgt_needed;

		if (!ksu_hide_rule_list)
			goto skip_rule_dup_check;

		// anti duplicate
		size_t offset = 0;
		while (ksu_hide_rule_list->len > offset) {
			const char *src_chk = ksu_hide_rule_list->data + offset;
			size_t src_sz = strlen(src_chk) + 1; // for \0

			const char *tgt_chk = src_chk + src_sz;
			size_t tgt_sz = strlen(tgt_chk) + 1; // for \0

			char src_buf[64], tgt_buf[64];
			snprintf(src_buf, sizeof(src_buf), ":%s:", src);
			snprintf(tgt_buf, sizeof(tgt_buf), ":%s:", tgt);

			if (!strcmp(src_chk, src_buf) && !strcmp(tgt_chk, tgt_buf))
				return;

			offset = offset + src_sz + tgt_sz;
		}

	skip_rule_dup_check:;
		size_t old_len = (ksu_hide_rule_list) ? ksu_hide_rule_list->len : 0;
		size_t new_total_len = old_len + needed_len;

		struct ksu_hide_buf *new_ptr = kmalloc(sizeof(*new_ptr) + new_total_len, GFP_KERNEL | __GFP_NOFAIL);
		new_ptr->len = new_total_len;

		if (ksu_hide_rule_list && old_len > 0)
			memcpy(new_ptr->data, ksu_hide_rule_list->data, old_len);

		char *w_ptr_src = new_ptr->data + old_len;
		sprintf(w_ptr_src, ":%s:", src);

		char *w_ptr_tgt = w_ptr_src + strlen(w_ptr_src) + 1;
		sprintf(w_ptr_tgt, ":%s:", tgt);

		struct ksu_hide_buf *old_ptr = __atomic_exchange_n(&ksu_hide_rule_list, new_ptr, __ATOMIC_ACQ_REL);
		ksu_selinux_hide_hazptr_free(old_ptr);

		pr_info("selinux_hide: tracking rule: %s %s\n", w_ptr_src, w_ptr_tgt);

	}

	return;
}

/*
 * Token-scoped poisoning (ignored-tail fix).
 *
 * Stock selinuxfs parses only the fields it needs (sscanf %s tokens,
 * or the whole up-to-NUL string for the context node) and ignores
 * everything after them.  Scanning the whole buffer for a hidden
 * type therefore rejects writes stock would accept, which is itself
 * a fingerprint.  Instead, only the label tokens stock actually
 * consumes are examined, and a hidden type name inside one is
 * poisoned in place by overwriting its first character with '_'
 * (ksu -> _su, ksu_file -> _su_file, lsposed_file -> _sposed_file,
 * adbroot -> _dbroot, su -> _u).  The poisoned name has the same
 * length, is not a type in the policy, and stock then fails the
 * lookup with the same -EINVAL an unknown type gets.  Bytes stock
 * ignores (trailing tokens, objname, username, anything after an
 * embedded NUL) are never touched.  All list entries are scanned
 * for every component; there is no early exit on a hit.
 *
 * Based on the tokenise-and-poison approach in SukiSU builtin
 * 1b91878b04, with local corrections: the poisoned kernel copy is
 * what gets fed to the stock handler (never the original user
 * buffer), validatetrans is covered, objname/username are left
 * alone, and all five procattr names are handled.
 */

/* selinuxfs inode numbers (security/selinux/selinuxfs.c enum sel_inos) */
#define KSU_SEL_CONTEXT		5
#define KSU_SEL_ACCESS		6
#define KSU_SEL_CREATE		7
#define KSU_SEL_RELABEL		8
#define KSU_SEL_USER		9
#define KSU_SEL_MEMBER		14
#define KSU_SEL_VALIDATE_TRANS	21

struct ksu_hide_token {
	char *start;
	size_t len;
};

static inline bool ksu_hide_is_space(char c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\v' ||
	       c == '\f' || c == '\r';
}

/*
 * Next sscanf-%s-style token at or after *pos: skip leading
 * whitespace, stop at whitespace or NUL.  An embedded NUL ends
 * tokenisation, matching stock.  Returns false if no token remains.
 */
static bool ksu_hide_next_token(char *buf, size_t size, size_t *pos,
				struct ksu_hide_token *tok)
{
	size_t i = *pos;

	while (i < size && ksu_hide_is_space(buf[i]))
		i++;
	if (i >= size || buf[i] == '\0') {
		*pos = i;
		return false;
	}
	tok->start = buf + i;
	while (i < size && buf[i] != '\0' && !ksu_hide_is_space(buf[i]))
		i++;
	tok->len = (buf + i) - tok->start;
	*pos = i;
	return true;
}

/* list entries are stored as ":name:"; compare a component to the name */
static inline bool ksu_hide_entry_matches(const char *entry, const char *comp,
					  size_t comp_len)
{
	size_t entry_len = strlen(entry);

	if (entry_len < 3)
		return false;
	return comp_len == entry_len - 2 &&
	       !memcmp(comp, entry + 1, comp_len);
}

/*
 * Poison every colon-delimited component of a label token that
 * exactly equals a hidden type name.  Scans the full type list for
 * every component, no early exit.
 */
static void ksu_hide_poison_label(const struct ksu_hide_token *tok)
{
	struct ksu_hide_buf *type_buf __cleanup(ksu_selinux_hide_put_buf) =
		ksu_selinux_hide_get_buf(&ksu_hide_type_list);
	size_t comp_off = 0;

	if (unlikely(!type_buf))
		return;

	while (comp_off <= tok->len) {
		size_t comp_len = 0;
		size_t offset = 0;

		while (comp_off + comp_len < tok->len &&
		       tok->start[comp_off + comp_len] != ':')
			comp_len++;

		if (comp_len) {
			while (type_buf->len > offset) {
				const char *entry = type_buf->data + offset;

				if (ksu_hide_entry_matches(entry,
							   tok->start + comp_off,
							   comp_len))
					tok->start[comp_off] = '_';
				offset += strlen(entry) + 1;
			}
		}
		if (comp_off + comp_len >= tok->len)
			break;
		comp_off += comp_len + 1;
	}
}

/*
 * Access node only: if a component of the source label equals a
 * rule source and a component of the target label equals the paired
 * rule target, poison the source component.  Full pair scan, no
 * early exit.
 */
static void ksu_hide_poison_rule(const struct ksu_hide_token *src_tok,
				 const struct ksu_hide_token *tgt_tok)
{
	struct ksu_hide_buf *rule_buf __cleanup(ksu_selinux_hide_put_buf) =
		ksu_selinux_hide_get_buf(&ksu_hide_rule_list);
	size_t offset = 0;

	if (unlikely(!rule_buf))
		return;

	while (rule_buf->len > offset) {
		const char *src_rule = rule_buf->data + offset;
		size_t src_sz = strlen(src_rule) + 1;
		const char *tgt_rule = src_rule + src_sz;
		size_t tgt_sz = strlen(tgt_rule) + 1;
		bool tgt_hit = false;
		size_t comp_off = 0;

		/* does any target component equal the rule target? */
		while (comp_off <= tgt_tok->len) {
			size_t comp_len = 0;

			while (comp_off + comp_len < tgt_tok->len &&
			       tgt_tok->start[comp_off + comp_len] != ':')
				comp_len++;
			if (comp_len &&
			    ksu_hide_entry_matches(tgt_rule,
						   tgt_tok->start + comp_off,
						   comp_len))
				tgt_hit = true;
			if (comp_off + comp_len >= tgt_tok->len)
				break;
			comp_off += comp_len + 1;
		}

		if (tgt_hit) {
			comp_off = 0;
			while (comp_off <= src_tok->len) {
				size_t comp_len = 0;

				while (comp_off + comp_len < src_tok->len &&
				       src_tok->start[comp_off + comp_len] != ':')
					comp_len++;
				if (comp_len &&
				    ksu_hide_entry_matches(src_rule,
							   src_tok->start + comp_off,
							   comp_len))
					src_tok->start[comp_off] = '_';
				if (comp_off + comp_len >= src_tok->len)
					break;
				comp_off += comp_len + 1;
			}
		}
		offset += src_sz + tgt_sz;
	}
}

/*
 * Stock parses the class field with sscanf %hu after the labels.
 * If it is not decimal (optional sign, then a digit), stock fails
 * with -EINVAL before any context lookup, so leave the buffer
 * untouched and let stock produce that result itself.
 */
static inline bool ksu_hide_token_is_decimal(const struct ksu_hide_token *tok)
{
	size_t i = 0;

	if (!tok->len)
		return false;
	if (tok->start[0] == '+' || tok->start[0] == '-')
		i = 1;
	return i < tok->len && tok->start[i] >= '0' && tok->start[i] <= '9';
}

/*
 * Poison the label fields stock consumes for this selinuxfs node,
 * in the kernel copy buf[0..size).  Everything else is left alone:
 * access token4+, create objname, user username, validatetrans
 * token5+, and all bytes after an embedded NUL.
 */
static void ksu_selinux_hide_filter(ino_t ino, char *buf, size_t size)
{
	struct ksu_hide_token tok[4];
	bool have[4] = { false, false, false, false };
	size_t pos = 0;
	int i;

	if (ino == KSU_SEL_CONTEXT) {
		/*
		 * Stock hands the whole buffer to
		 * security_context_to_sid(), which parses it as a C
		 * string: the label runs to the first NUL, whitespace
		 * included.  Nothing after that NUL is consumed.
		 */
		size_t len = 0;

		while (len < size && buf[len] != '\0')
			len++;
		tok[0].start = buf;
		tok[0].len = len;
		ksu_hide_poison_label(&tok[0]);
		return;
	}

	for (i = 0; i < 4; i++)
		have[i] = ksu_hide_next_token(buf, size, &pos, &tok[i]);

	switch (ino) {
	case KSU_SEL_ACCESS:
		if (!have[2] || !ksu_hide_token_is_decimal(&tok[2]))
			return;
		ksu_hide_poison_label(&tok[0]);
		ksu_hide_poison_label(&tok[1]);
		ksu_hide_poison_rule(&tok[0], &tok[1]);
		break;
	case KSU_SEL_CREATE:
	case KSU_SEL_RELABEL:
	case KSU_SEL_MEMBER:
		if (!have[2] || !ksu_hide_token_is_decimal(&tok[2]))
			return;
		ksu_hide_poison_label(&tok[0]);
		ksu_hide_poison_label(&tok[1]);
		break;
	case KSU_SEL_USER:
		if (have[0])
			ksu_hide_poison_label(&tok[0]);
		break;
	case KSU_SEL_VALIDATE_TRANS:
		if (!have[2] || !ksu_hide_token_is_decimal(&tok[2]))
			return;
		ksu_hide_poison_label(&tok[0]);
		ksu_hide_poison_label(&tok[1]);
		if (have[3])
			ksu_hide_poison_label(&tok[3]);
		break;
	default:
		break;
	}
}

/* procattr / security.selinux value: poison the first label token */
static void ksu_selinux_hide_poison_first_token(char *buf, size_t size)
{
	struct ksu_hide_token tok;
	size_t pos = 0;

	if (ksu_hide_next_token(buf, size, &pos, &tok))
		ksu_hide_poison_label(&tok);
}

#endif
