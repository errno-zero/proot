#define _GNU_SOURCE

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define MY_ARCH AUDIT_ARCH_X86_64
#elif defined(__i386__)
#define MY_ARCH AUDIT_ARCH_I386
#elif defined(__aarch64__)
#define MY_ARCH AUDIT_ARCH_AARCH64
#elif defined(__arm__)
#define MY_ARCH AUDIT_ARCH_ARM
#endif

/* blocked_renameat2 COMMAND [ARGS...]: run COMMAND where renameat2(2) raises
 * SIGSYS if it is given flags.  Without them, the C library of Android uses
 * it for rename(3).  Exit with 125 if there's no such filter.  */
int main(int argc, char **argv)
{
#if defined(SYS_renameat2) && defined(MY_ARCH)
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, MY_ARCH, 0, 5),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_renameat2, 0, 3),
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[4])),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog program = {
		.len = sizeof(filter) / sizeof(filter[0]),
		.filter = filter,
	};

	if (   argc < 2
	    || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
	    || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) < 0)
		return 125;

	execvp(argv[1], argv + 1);
	perror("execvp");
	return 1;
#else
	(void) argc;
	(void) argv;
	return 125;
#endif
}
