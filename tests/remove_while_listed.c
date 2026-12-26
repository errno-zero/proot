#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

/* A library to preload in PRoot: it does what another PRoot could do at
 * the same time.  When this one looks at a hard link named "removed", the
 * link count of its file is about to change, so its chain can't be
 * followed; then this name is removed, before PRoot gets the lock.  */
static char removed[4096];
static enum { WAITING, FOUND, CHANGING } state = WAITING;

ssize_t readlink(const char *path, char *buffer, size_t size)
{
	const char *name = strrchr(path, '/');

	if (state == WAITING && name != NULL && strcmp(name, "/removed") == 0
	    && strlen(path) < sizeof(removed)) {
		strcpy(removed, path);
		state = FOUND;
	}
	else if (state == FOUND) {
		state = CHANGING;
		errno = ENOENT;
		return -1;
	}

	return syscall(SYS_readlinkat, AT_FDCWD, path, buffer, size);
}

int flock(int fd, int operation)
{
	if (state == CHANGING)
		(void) syscall(SYS_unlinkat, AT_FDCWD, removed, 0);

	return syscall(SYS_flock, fd, operation);
}
