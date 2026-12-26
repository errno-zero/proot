#define _GNU_SOURCE

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* A library to preload in PRoot: it kills the process just before the
 * KILL_AT-th change it makes to a file whose path contains KILL_PATH.
 * The tracees name these files otherwise.  With NO_SPACE, its files can't
 * be symbolic links.  With NO_EXCHANGE, there's no renameat2(2), as before
 * Linux 3.15.  With SLOW, it takes 30 ms to make a symbolic link.  */
static void step(const char *path1, const char *path2)
{
	const char *at = getenv("KILL_AT");
	const char *path = getenv("KILL_PATH");
	static int count;

	if (at == NULL || path == NULL)
		return;
	if (strstr(path1, path) == NULL && strstr(path2, path) == NULL)
		return;
	if (++count == atoi(at))
		kill(getpid(), SIGKILL);
}

int rename(const char *old, const char *new)
{
	step(old, new);
	return syscall(SYS_renameat, AT_FDCWD, old, AT_FDCWD, new);
}

int symlink(const char *target, const char *path)
{
	step(path, path);
	if (getenv("NO_SPACE") != NULL && strstr(path, ".l2s.") != NULL) {
		errno = ENOSPC;
		return -1;
	}
	if (getenv("SLOW") != NULL)
		usleep(30000);
	return syscall(SYS_symlinkat, target, AT_FDCWD, path);
}

int unlink(const char *path)
{
	step(path, path);
	return syscall(SYS_unlinkat, AT_FDCWD, path, 0);
}

/* C libraries may lack a function for renameat2(2).  */
long syscall(long number, ...)
{
	static long (*real_syscall)(long, ...) = NULL;
	long args[6];
	va_list ap;
	int i;

	va_start(ap, number);
	for (i = 0; i < 6; i++)
		args[i] = va_arg(ap, long);
	va_end(ap);

	if (real_syscall == NULL)
		real_syscall = (long (*)(long, ...)) dlsym(RTLD_NEXT, "syscall");

#ifdef SYS_renameat2
	if (number == SYS_renameat2) {
		step((const char *) args[1], (const char *) args[3]);
		if (getenv("NO_EXCHANGE") != NULL) {
			errno = ENOSYS;
			return -1;
		}
	}
#endif

	return real_syscall(number, args[0], args[1], args[2], args[3], args[4], args[5]);
}
