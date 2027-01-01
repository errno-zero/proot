/* Refuse syscalls with SIGSYS as the sandboxes of Firefox and Chromium do,
 * and answer them in the handler of this signal.  Prints "ok" on success.  */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
#include <ucontext.h>
#include <unistd.h>

#if defined(__x86_64__)
#define ARG_1(context) ((context)->uc_mcontext.gregs[REG_RDI])
#define ARG_2(context) ((context)->uc_mcontext.gregs[REG_RSI])
#define RESULT(context) ((context)->uc_mcontext.gregs[REG_RAX])
#define NUMBER(context) ((context)->uc_mcontext.gregs[REG_RAX])
#define ADDRESS(context) ((context)->uc_mcontext.gregs[REG_RIP])
#elif defined(__aarch64__)
#define ARG_1(context) ((context)->uc_mcontext.regs[0])
#define ARG_2(context) ((context)->uc_mcontext.regs[1])
#define RESULT(context) ((context)->uc_mcontext.regs[0])
#define NUMBER(context) ((context)->uc_mcontext.regs[8])
#define ADDRESS(context) ((context)->uc_mcontext.pc)
#endif

/* The filter tells the handler which one of its rules applied.  */
#define TAG 7
#define ANSWER 1234

#ifdef RESULT
static volatile long expected[3];
static const char *volatile difference;
static char target[4096] = "/left/from/before";

/* Chromium ends the process if the number or the address differ.  */
static void answer(int signal, siginfo_t *info, void *data)
{
	ucontext_t *context = data;

	(void) signal;
	difference = (info->si_errno != TAG ? "other tag"
		: info->si_syscall != expected[0] ? "other syscall"
		: (int) NUMBER(context) != info->si_syscall ? "other number in the registers"
		: (void *) ADDRESS(context) != info->si_call_addr ? "other address"
		: (long) ARG_1(context) != expected[1] ? "other first argument"
		: (long) ARG_2(context) != expected[2] ? "other second argument"
		: NULL);
	RESULT(context) = ANSWER;
}

static bool check(const char *name, long number, long arg1, long arg2, long arg3)
{
	long result;

	expected[0] = number;
	expected[1] = arg1;
	expected[2] = arg2;
	difference = "not called";

	result = syscall(number, arg1, arg2, arg3, sizeof(target));
	if (result != ANSWER || difference != NULL) {
		printf("%s: %ld, handler: %s\n", name, result,
			difference != NULL ? difference : "ok");
		return false;
	}
	return true;
}

/* Nothing changes between these calls, PRoot must not take the registers of
 * one for what it has left in them during another syscall.  */
static bool check_repeated(void)
{
	bool is_ok = true;
	int i;

	expected[0] = SYS_sethostname;
	expected[1] = 42;
	expected[2] = 4;
	for (i = 0; i < 20; i++) {
		difference = "not called";
		if (syscall(SYS_sethostname, 42, 4, 0, 0, 0, 0) != ANSWER || difference != NULL)
			is_ok = false;
	}
	if (!is_ok)
		puts("the handler went wrong for a repeated syscall");
	return is_ok;
}

int main(void)
{
	struct sigaction action = { .sa_sigaction = answer, .sa_flags = SA_SIGINFO };
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_openat, 3, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_readlinkat, 2, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_statfs, 1, 0),
		BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_sethostname, 0, 1),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP | TAG),
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog program = { sizeof(filter) / sizeof(filter[0]), filter };
	const char *path = "/proc/self/exe";
	struct statfs stats;
	const int directory = open("/proc/self", O_RDONLY | O_DIRECTORY);
	bool is_ok = true;
	int i;

	if (   sigaction(SIGSYS, &action, NULL) < 0
	    || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
	    || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) < 0)
		return 125;

	for (i = 0; i < 3; i++) {
		/* PRoot translates the path of these ones...  */
		is_ok &= check("openat", SYS_openat, AT_FDCWD, (long) path, O_RDONLY);
		is_ok &= check("statfs", SYS_statfs, (long) path, (long) &stats, 0);
		/* ... and the result of this one...  */
		is_ok &= check("readlinkat", SYS_readlinkat, directory, (long) "exe", (long) target);
		/* ... doesn't know this one...  */
		is_ok &= check("sethostname", SYS_sethostname, 42, 4, 0);
		/* ... and has to go on with the next ones.  */
		if (access(path, X_OK) < 0) {
			perror("access");
			is_ok = false;
		}
	}

	is_ok &= check_repeated();

	if (is_ok)
		puts("ok");
	return !is_ok;
}
#else
int main(void)
{
	return 125;
}
#endif
