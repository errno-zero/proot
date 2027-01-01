/* Make a syscall while all signals are blocked, as the C library does when a
 * thread starts, and check that the handler of SIGSYS is still there.  Run
 * this where acct(2) raises SIGSYS, see refuse.c.  Prints "ok" on success.  */

#define _GNU_SOURCE
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void handle(int signal)
{
	(void) signal;
}

/* Another thread can install the handler once the signals are blocked.  */
static bool keeps_handler(const sigset_t *set, bool is_installed_before)
{
	struct sigaction action = { .sa_handler = handle };
	struct sigaction none = { .sa_handler = SIG_DFL };
	struct sigaction current;
	sigset_t previous;

	sigaction(SIGSYS, is_installed_before ? &action : &none, NULL);
	sigprocmask(SIG_BLOCK, set, &previous);
	sigaction(SIGSYS, &action, NULL);
	syscall(SYS_acct, NULL);
	sigprocmask(SIG_SETMASK, &previous, NULL);
	sigaction(SIGSYS, NULL, &current);

	return current.sa_handler == handle;
}

/* A program may have blocked all signals in another way, before the C library
 * does so.  */
static bool keeps_handler_if_nested(const sigset_t *set)
{
	sigset_t previous;
	bool result;

	sigprocmask(SIG_SETMASK, set, &previous);
	result = keeps_handler(set, true);
	sigprocmask(SIG_SETMASK, &previous, NULL);
	return result;
}

/* A program that blocks SIGSYS on purpose can still do so.  */
static bool is_blocked(int how, const sigset_t *set)
{
	sigset_t current, previous;

	sigprocmask(how, set, &previous);
	sigprocmask(SIG_SETMASK, &previous, &current);
	return sigismember(&current, SIGSYS) == 1;
}

/* musl blocks all signals in raise(3), and twice in fork(2): a signal the
 * program had blocked before must not arrive then, also not in a child.  */
static bool stays_blocked(const sigset_t *set, const sigset_t *sigsys, bool is_child)
{
	sigset_t current, previous;
	int status = 0;
	pid_t pid = 0;

	sigprocmask(SIG_BLOCK, sigsys, &previous);
	sigprocmask(SIG_BLOCK, set, NULL);
	if (is_child)
		pid = fork();
	if (pid == 0) {
		sigprocmask(SIG_BLOCK, set, NULL);
		sigprocmask(SIG_BLOCK, NULL, &current);
		status = !sigismember(&current, SIGSYS);
		if (is_child)
			_exit(status);
	}
	else if (waitpid(pid, &status, 0) != pid)
		status = 1;
	sigprocmask(SIG_SETMASK, &previous, NULL);
	return status == 0;
}

/* The kernel doesn't change the registers of the arguments, so a program may
 * go on using them.  */
static bool keeps_registers(void)
{
	sigset_t all;

	sigfillset(&all);
#if defined(__x86_64__)
	const sigset_t *mask = &all;
	long result = SYS_rt_sigprocmask;
	register long size asm("r10") = 8;
	asm volatile ("syscall" : "+a" (result), "+S" (mask)
		: "D" (SIG_BLOCK), "d" (NULL), "r" (size) : "rcx", "r11", "memory");
	return result == 0 && mask == &all;
#elif defined(__aarch64__)
	register long result asm("x0") = SIG_BLOCK;
	register const sigset_t *mask asm("x1") = &all;
	register void *previous asm("x2") = NULL;
	register long size asm("x3") = 8;
	register long number asm("x8") = SYS_rt_sigprocmask;
	asm volatile ("svc 0" : "+r" (result), "+r" (mask)
		: "r" (previous), "r" (size), "r" (number) : "memory");
	return result == 0 && mask == &all;
#else
	return true;
#endif
}

int main(void)
{
	/* Programs that report crashes don't block what a fault raises.  */
	static const int faults[] = { SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV };
	static const int how[] = { SIG_BLOCK, SIG_SETMASK };
	sigset_t sets[2], sigsys, none;
	bool is_ok = true;
	size_t i;

	/* The parent may have blocked some.  */
	sigemptyset(&none);
	sigprocmask(SIG_SETMASK, &none, NULL);

	sigfillset(&sets[0]);
	sigfillset(&sets[1]);
	for (i = 0; i < sizeof(faults) / sizeof(faults[0]); i++)
		sigdelset(&sets[1], faults[i]);
	sigemptyset(&sigsys);
	sigaddset(&sigsys, SIGSYS);

	for (i = 0; i < 2; i++) {
		if (!keeps_handler(&sets[i], true)) {
			printf("%zu: the handler is gone\n", i);
			is_ok = false;
		}
		if (!keeps_handler(&sets[i], false)) {
			printf("%zu: the handler that was installed later is gone\n", i);
			is_ok = false;
		}
		if (!keeps_handler_if_nested(&sets[i])) {
			printf("%zu: the handler is gone if all signals were blocked before\n", i);
			is_ok = false;
		}
		if (!is_blocked(how[i], &sigsys)) {
			printf("%zu: SIGSYS can't be blocked\n", i);
			is_ok = false;
		}
		if (!stays_blocked(&sets[i], &sigsys, false)) {
			printf("%zu: SIGSYS doesn't stay blocked\n", i);
			is_ok = false;
		}
		if (!stays_blocked(&sets[i], &sigsys, true)) {
			printf("%zu: SIGSYS doesn't stay blocked in a child\n", i);
			is_ok = false;
		}
	}

	if (!keeps_registers()) {
		puts("the registers have changed");
		is_ok = false;
	}

	if (is_ok)
		puts("ok");
	return !is_ok;
}
