#define _GNU_SOURCE

#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* A library to preload in PRoot: it does what other processes could do at
 * the same time.  Once PRoot has seen that "name" is an ordinary file, this
 * name is replaced with a hard link of "file", which is in the same
 * directory, and the link count of this file is about to change.  This
 * change is over when PRoot looks at this name again.  */
static char intermediate[4096];
static char final[4096];
static char moved[4096];
static enum { WAITING, CHANGING, OVER } state = WAITING;

static int is_name(const char *path)
{
	const char *name = strrchr(path, '/');

	return name != NULL && strcmp(name, "/name") == 0;
}

static ssize_t real_readlink(const char *path, char *buffer, size_t size)
{
	static ssize_t (*function)(const char *, char *, size_t);

	if (function == NULL)
		function = (ssize_t (*)(const char *, char *, size_t)) dlsym(RTLD_NEXT, "readlink");

	return function(path, buffer, size);
}

static void before(const char *path)
{
	if (state == CHANGING && is_name(path)) {
		state = OVER;
		(void) rename(moved, final);
	}
}

static void after(const char *path)
{
	char file[4096];

	if (state != WAITING || !is_name(path) || strlen(path) >= sizeof(file))
		return;
	strcpy(file, path);
	strcpy(strrchr(file, '/'), "/file");

	if (   real_readlink(file, intermediate, sizeof(intermediate) - 1) < 0
	    || real_readlink(intermediate, final, sizeof(final) - 1) < 0)
		return;
	strcpy(moved, final);
	moved[strlen(moved) - 1]++;

	state = CHANGING;
	(void) unlink(path);
	(void) symlink(intermediate, path);
	(void) rename(final, moved);
}

ssize_t readlink(const char *path, char *buffer, size_t size)
{
	before(path);
	return real_readlink(path, buffer, size);
}

/* C libraries have one of these functions, or both.  */
#define LSTAT(name)								\
	int my_##name(const char *path, void *statl) __asm__(#name);		\
	int my_##name(const char *path, void *statl)				\
	{									\
		int (*function)(const char *, void *);				\
		int status;							\
										\
		function = (int (*)(const char *, void *)) dlsym(RTLD_NEXT, #name);	\
		before(path);							\
		status = function(path, statl);					\
		after(path);							\
		return status;							\
	}

LSTAT(lstat)
LSTAT(lstat64)
