#include "kernel_compat.h"
#include <linux/security.h>
#include <linux/errno.h>
#include <linux/cred.h>

int bb_cred_prepare(struct cred *new, const struct cred *old, gfp_t gfp);
void bb_cred_transfer(struct cred *new, const struct cred *old);
int bb_bprm_set_creds(struct linux_binprm *bprm);

int __maybe_unused bbg_process_setpermissive(void);
int __maybe_unused bbg_test_domain_transition(u32 target_secid);

#ifdef BBG_USE_DEFINE_LSM
struct lsm_blob_sizes bbg_blob_sizes __ro_after_init = {
	.lbs_cred = sizeof(struct bbg_cred_security_struct),
};
#elif !defined(BBG_COMPAT_SELINUX_CRED)
static inline struct task_security_struct *selinux_cred(const struct cred *cred)
{
	return cred->security;
}
#endif

int bb_cred_prepare(struct cred *new, const struct cred *old,
					gfp_t gfp)
{
	const struct bbg_cred_security_struct *old_tsec = bbg_cred(old);
	struct bbg_cred_security_struct *tsec = bbg_cred(new);

	*tsec = *old_tsec;
	return 0;
}
void bb_cred_transfer(struct cred *new, const struct cred *old)
{
	const struct bbg_cred_security_struct *old_tsec = bbg_cred(old);
	struct bbg_cred_security_struct *tsec = bbg_cred(new);

	*tsec = *old_tsec;
}

/*
 * Resolve a root-impl domain SID, caching only on success.  The domain
 * may not exist yet at first execve (ksud/magisk inject their sepolicy
 * after policy load), so a failed lookup must be retried on the next
 * execve instead of being cached as a permanent miss.  0 (SECSID_NULL)
 * means unresolved; a real SID is never 0.  Local deviation from
 * upstream 48d9fdea (upstream issue #89, unfixed on main); drop when
 * upstream merges an equivalent fix.
 */
static u32 su_sid, magisk_sid, ksu_sid;

static u32 bbg_resolve_domain_sid(const char *ctx, u32 *cache)
{
	u32 sid = READ_ONCE(*cache);

	if (!sid && !security_secctx_to_secid(ctx, strlen(ctx), &sid) && sid)
		WRITE_ONCE(*cache, sid);
	return sid;
}

int bb_bprm_set_creds(struct linux_binprm *bprm)
{
	u32 su_sid_local, magisk_sid_local, ksu_sid_local;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 18, 0)
	struct task_security_struct *new_selinux_tsec;
	const struct task_security_struct *old_selinux_tsec;
#else
	struct cred_security_struct *new_selinux_tsec;
	const struct cred_security_struct *old_selinux_tsec;
#endif
	const struct bbg_cred_security_struct *old_bbg_tsec;
	struct bbg_cred_security_struct *new_bbg_tsec;

	old_selinux_tsec = selinux_cred(current_cred());
	new_selinux_tsec = selinux_cred(bprm->cred);
	new_bbg_tsec = bbg_cred(bprm->cred);
	old_bbg_tsec = bbg_cred(current_cred());

	new_bbg_tsec->is_untrusted_process = old_bbg_tsec->is_untrusted_process;

	if (new_bbg_tsec->is_untrusted_process) {
		return 0; // already flag as untrusted_process, no need check current domain
	}

	if (unlikely(!selinux_initialized_compat())) return 0; // we keep this only for module scripts, i don't want hook execve

	su_sid_local = bbg_resolve_domain_sid("u:r:su:s0", &su_sid);
	magisk_sid_local = bbg_resolve_domain_sid("u:r:magisk:s0", &magisk_sid);
	ksu_sid_local = bbg_resolve_domain_sid("u:r:ksu:s0", &ksu_sid);

	if (unlikely(
		old_selinux_tsec->sid == su_sid_local || old_selinux_tsec->osid == su_sid_local || // kernelsu old
		new_selinux_tsec->sid == su_sid_local || new_selinux_tsec->osid == su_sid_local ||

                old_selinux_tsec->sid == ksu_sid_local || old_selinux_tsec->osid == ksu_sid_local || // kernelsu new
                new_selinux_tsec->sid == ksu_sid_local || new_selinux_tsec->osid == ksu_sid_local ||

		old_selinux_tsec->sid == magisk_sid_local || old_selinux_tsec->osid == magisk_sid_local || // magisk/apatch
		new_selinux_tsec->sid == magisk_sid_local || new_selinux_tsec->osid == magisk_sid_local
	)) {
		new_bbg_tsec->is_untrusted_process = 1;
		pr_debug("baseband_guard: pid %d has been marked as untrusted process due to its selinux domain\n",
			current->pid);
	}

	return 0;
}

int __maybe_unused bbg_process_setpermissive(void)
{
	return 0;
}

int __maybe_unused bbg_test_domain_transition(u32 target_secid)
{
	return 0;
}

#ifndef BBG_USE_DEFINE_LSM
struct bbg_cred_security_struct* bbg_cred(const struct cred *cred) {
	return &((struct task_security_struct *)cred->security)->bbg_cred;
}
#endif
