#define _GNU_SOURCE

#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

/* A library to preload in PRoot: it takes 30 ms to make a symbolic link.  */
int symlink(const char *target, const char *path)
{
	usleep(30000);
	return syscall(SYS_symlinkat, target, AT_FDCWD, path);
}
