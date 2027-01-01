/* Usage: refuse SYSCALL VALUE COMMAND [ARGS...]
 *        refuse --call SYSCALL
 *
 * The first form runs COMMAND where SYSCALL, either "acct" or "chroot",
 * raises SIGSYS with this VALUE.  The policy Android has for its apps does
 * so with the value 0, sandboxes use others.  The second form makes this
 * syscall without a handler for SIGSYS, and prints "ok" if it survives.  It
 * has to remove the one bionic gives each program to report crashes.  */

#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static int get_number(const char *name)
{
	return strcmp(name, "chroot") == 0 ? SYS_chroot : SYS_acct;
}

int main(int argc, char *argv[])
{
	if (argc == 3 && strcmp(argv[1], "--call") == 0) {
		signal(SIGSYS, SIG_DFL);
		syscall(get_number(argv[2]), NULL);
		puts("ok");
		return 0;
	}
	if (argc < 4)
		return 1;

	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, get_number(argv[1]), 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | atoi(argv[2])),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog program = { sizeof(filter) / sizeof(filter[0]), filter };

	if (   prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
	    || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) < 0)
		return 125;

	execvp(argv[3], argv + 3);
	perror("execvp");
	return 1;
}
