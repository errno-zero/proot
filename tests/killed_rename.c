#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* A library to preload in PRoot: it kills the process just before the
 * KILL_AT-th change it makes to a file whose path contains KILL_PATH.
 * The tracees name these files otherwise.  With NO_SPACE, its files can't
 * be symbolic links.  */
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
	return syscall(SYS_symlinkat, target, AT_FDCWD, path);
}

int unlink(const char *path)
{
	step(path, path);
	return syscall(SYS_unlinkat, AT_FDCWD, path, 0);
}
