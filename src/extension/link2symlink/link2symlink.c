#include <stdio.h>     /* rename(2), renameat(2), */
#include <stdlib.h>    /* getenv, free, */
#include <fcntl.h>     /* open(2), openat(2), AT_FDCWD, O_*, */
#include <unistd.h>    /* symlink(2), symlinkat(2), readlink(2), lstat(2), unlink(2), unlinkat(2)*/
#include <string.h>    /* str*, strrchr, strcat, strcpy, strncpy, strncmp */
#include <sys/types.h> /* lstat(2), */
#include <sys/stat.h>  /* lstat(2), */
#include <sys/file.h>  /* flock(2), */
#include <sys/syscall.h> /* SYS_renameat2, */
#include <sys/ptrace.h>/* PTRACE_SYSCALL, */
#include <errno.h>     /* E*, */
#include <signal.h>    /* sigaction(2), SIGSYS, */
#include <limits.h>    /* PATH_MAX, */
#include <ctype.h>     /* isdigit, */
#include <stdbool.h>   /* bool, true, false, */
#include <stddef.h>    /* offsetof(), */
#include <stdint.h>    /* uint*_t, */
#include <dirent.h>    /* DT_LNK, IFTODT, */
#include <time.h>      /* clock_gettime(2), */
#include <talloc.h>    /* talloc_*, */

#include "cli/note.h"
#include "execve/execve.h"
#include "extension/extension.h"
#include "tracee/tracee.h"
#include "tracee/abi.h"
#include "tracee/mem.h"
#include "tracee/statx.h"
#include "syscall/syscall.h"
#include "syscall/sysnum.h"
#include "syscall/chain.h"
#include "path/binding.h"
#include "path/path.h"
#include "path/f2fs-bug.h"
#include "arch.h"
#include "attribute.h"

#ifdef USERLAND
#define PREFIX ".proot.l2s."
#endif 
#ifndef USERLAND
#define PREFIX ".l2s."
#endif 
#define DELETED_SUFFIX " (deleted)"

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif

#ifndef IFTODT
#define IFTODT(mode) (((mode) & S_IFMT) >> 12)
#endif

static int decrement_intermediate_count(Tracee *tracee, const char original[PATH_MAX],
					const char intermediate[PATH_MAX]);

/**
 * Configuration of this extension, attached to each tracee.  It only
 * describes the syscall being processed, hence it is never shared with
 * children.
 */
typedef struct {
	/* Host path of the last faked hard link the path being translated
	 * went through, that is, the name the tracee reached a file of the
	 * l2s directory by.  Empty when it went through none.  */
	char dereferenced_link[PATH_MAX];

	/* Host path of the faked hard link the syscall being processed
	 * was redirected away from.  Empty otherwise.  */
	char pending_link[PATH_MAX];

	/* Host path of the ordinary file the syscall being processed is
	 * about, if it may become a faked hard link before the kernel looks
	 * for it, c.f. remember_ordinary_file().  Empty otherwise.  */
	char pending_file[PATH_MAX];

	/* The error that tells it did, or 0 if there's more to check.  */
	int pending_error;

	/* Whether this syscall is about to be made again because its file
	 * was moved, c.f. repeat_missed_syscall(), and how many times it
	 * already was.  */
	bool is_repeated;
	int nb_repetitions;
} Link2SymlinkConfig;

/**
 * Return the configuration of this @extension, allocating it first if
 * @allocate is true.  This function returns NULL if there's none.
 */
static Link2SymlinkConfig *get_config(Extension *extension, bool allocate)
{
	if (extension->config == NULL) {
		if (!allocate)
			return NULL;
		extension->config = talloc_zero(extension, Link2SymlinkConfig);
	}

	return talloc_get_type(extension->config, Link2SymlinkConfig);
}

/**
 * Descriptors that were opened through a faked hard link.  The kernel
 * only knows such a file under the name it was given in the l2s
 * directory -- that's what it reports in "/proc/<PID>/fd/<FD>" -- so
 * these entries remember the name its tracee used instead.  There's no
 * bookkeeping for close(2), dup(2) or fork(2): an entry is matched by the
 * file it leads to rather than by its descriptor number alone, and one
 * that doesn't lead to the expected file is ignored.
 */
#define FD_CACHE_SIZE 64

static struct {
	pid_t pid;
	int fd;
	char *link;
} fd_cache[FD_CACHE_SIZE];
static size_t fd_cache_index;

/**
 * The directory PROOT_L2S_DIR asks the backing files to be kept in,
 * remembered as a descriptor rather than as a name.
 *
 * It has to be a descriptor because the operations below are performed
 * by PRoot itself, with raw host syscalls that no translation applies
 * to: a tracee that replaces the directory with a symbolic link -- it
 * only takes "rm -rf" and "ln -s" on a path it owns, inside its own
 * rootfs, with no concurrency and nothing bound from the host -- has
 * every backing file created outside the rootfs from then on, at a
 * destination of its choosing.  The name is resolved afresh by every
 * one of those syscalls, so checking it beforehand settles nothing;
 * opening it once, O_NOFOLLOW, and naming each entry (descriptor, name)
 * afterwards is what ties the writes to the inode that was checked.
 *
 * The paths recorded *inside* the symbolic links are deliberately left
 * as they were, that is, absolute host paths into this directory: that
 * is what the canonicalization dereferences them through, c.f.
 * detranslate_path().  Only the syscalls change, never the contents.
 *
 * A tracee that re-points the directory afterwards therefore no longer
 * redirects anything; it merely breaks the links of its own rootfs,
 * since the descriptor still names the directory the paths spell out.
 */
static char l2s_directory[PATH_MAX];
static size_t l2s_directory_length;

/* The same without symbolic links, as it was when PRoot started: no
 * tracee can have replaced it by then.  Empty if it didn't exist.  */
static char real_l2s_directory[PATH_MAX];

static int l2s_directory_fd = -1;
static bool l2s_directory_known;

/**
 * Copy PROOT_L2S_DIR into @l2s_directory, without its trailing slashes
 * so that a path can be matched against it by comparison.  This
 * function returns false if no l2s directory is configured, in which
 * case each intermediate is created next to the file it stands for and
 * there is nothing here to protect: that path is canonicalized, hence
 * already confined to the guest rootfs.
 */
static bool get_l2s_directory(void)
{
	const char *value;
	size_t length;

	if (l2s_directory_known)
		return l2s_directory[0] != '\0';

	l2s_directory_known = true;

	value = getenv("PROOT_L2S_DIR");
	if (value == NULL || value[0] == '\0')
		return false;

	length = strlen(value);
	if (length >= PATH_MAX)
		return false;

	while (length > 1 && value[length - 1] == '/')
		length--;

	memcpy(l2s_directory, value, length);
	l2s_directory[length] = '\0';
	l2s_directory_length = length;

	if (realpath(l2s_directory, real_l2s_directory) == NULL)
		real_l2s_directory[0] = '\0';

	return true;
}

/**
 * Answer a descriptor on the l2s directory, opening it on first use.
 * This function returns -errno if it can't be opened -- O_NOFOLLOW, so
 * a symbolic link left under that name is a refusal and not something
 * to follow.
 */
static int open_l2s_directory(void)
{
	if (l2s_directory_fd >= 0)
		return l2s_directory_fd;

	if (!get_l2s_directory())
		return -ENOENT;

	l2s_directory_fd = open(l2s_directory,
				O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
	if (l2s_directory_fd < 0)
		return errno > 0 ? -errno : -ENOENT;

	return l2s_directory_fd;
}

/**
 * Tell how @path has to be named.  On success *@dir_fd is a descriptor
 * on the l2s directory and *@name is the entry in it, or *@dir_fd is -1
 * and *@name is @path itself when @path doesn't lie directly in that
 * directory -- no l2s directory configured, an intermediate created
 * next to its file, or a chain some older version left elsewhere.
 *
 * This function returns -1 with errno set when @path *is* in the l2s
 * directory but that directory can't be opened.  Falling back to the
 * plain path there would defeat the whole point, since that is exactly
 * the state a tracee arranges when it wants the operation to land
 * somewhere else.
 */
static int l2s_entry(const char *path, int *dir_fd, const char **name)
{
	const char *base;
	int fd;

	*dir_fd = -1;
	*name = path;

	if (!get_l2s_directory())
		return 0;

	if (strncmp(path, l2s_directory, l2s_directory_length) != 0
	    || path[l2s_directory_length] != '/')
		return 0;

	base = path + l2s_directory_length + 1;
	if (base[0] == '\0' || strchr(base, '/') != NULL)
		return 0;

	fd = open_l2s_directory();
	if (fd < 0) {
		errno = -fd;
		return -1;
	}

	*dir_fd = fd;
	*name = base;

	return 0;
}

/**
 * The handful of operations this extension performs on the l2s
 * directory, each naming its entry relative to the descriptor above
 * when that is where it lies.  They keep the return convention of the
 * calls they stand for: 0 or -1 with errno set.
 */
static int l2s_lstat(const char *path, struct stat *statl)
{
	const char *name;
	int dir_fd;

	if (l2s_entry(path, &dir_fd, &name) < 0)
		return -1;

	return (dir_fd < 0) ? lstat(path, statl) : fstatat(dir_fd, name, statl, AT_SYMLINK_NOFOLLOW);
}

static int l2s_symlink(const char *target, const char *path)
{
	const char *name;
	int dir_fd;

	if (l2s_entry(path, &dir_fd, &name) < 0)
		return -1;

	return (dir_fd < 0) ? symlink(target, path) : symlinkat(target, dir_fd, name);
}

static int l2s_unlink(const char *path)
{
	const char *name;
	int dir_fd;

	if (l2s_entry(path, &dir_fd, &name) < 0)
		return -1;

	return (dir_fd < 0) ? unlink(path) : unlinkat(dir_fd, name, 0);
}

static int l2s_rename(const char *old_path, const char *new_path)
{
	const char *old_name;
	const char *new_name;
	int old_dir_fd;
	int new_dir_fd;

	if (l2s_entry(old_path, &old_dir_fd, &old_name) < 0)
		return -1;
	if (l2s_entry(new_path, &new_dir_fd, &new_name) < 0)
		return -1;

	if (old_dir_fd < 0 && new_dir_fd < 0)
		return rename(old_path, new_path);

	/* An absolute path with AT_FDCWD is the side that isn't in the
	 * l2s directory -- the file being moved into it, typically.  */
	return renameat(old_dir_fd < 0 ? AT_FDCWD : old_dir_fd, old_name,
			new_dir_fd < 0 ? AT_FDCWD : new_dir_fd, new_name);
}

/* Whether a tracee is making a syscall again, c.f. repeat_missed_syscall().  */
static bool is_repeating;

/**
 * Let the tracee that is making its syscall again, if there's one, find
 * its file before PRoot moves this file once more.  Two tracees could get
 * in step otherwise: each time one of them was about to open a file, PRoot
 * had just handled the next change the other one made to it.  This lasted
 * for up to a hundred attempts, the most repeat_missed_syscall() makes.
 */
static void wait_for_repeated_syscall(void)
{
	if (!is_repeating)
		return;

	is_repeating = false;
	usleep(1000);
}

static volatile sig_atomic_t sigsys_received;

static void remember_sigsys(int signum UNUSED)
{
	sigsys_received = 1;
}

/**
 * Tell whether PRoot itself can use renameat2(2).  Android allows it for
 * apps since it has a seccomp policy for them, but another one may raise
 * SIGSYS, which would kill PRoot and all of its tracees.
 */
static bool can_use_renameat2(void)
{
	static bool is_known = false;
	static bool is_usable = false;
#ifdef SYS_renameat2
	const struct sigaction action = { .sa_handler = remember_sigsys };
	struct sigaction former_action;

	if (!is_known && sigaction(SIGSYS, &action, &former_action) == 0) {
		/* There's no file with an empty name.  A policy can depend
		 * on the flags: the C library of Android uses this syscall
		 * without them for rename(3).  */
		is_usable = (   syscall(SYS_renameat2, AT_FDCWD, "", AT_FDCWD, "", RENAME_EXCHANGE) < 0
			     && errno == ENOENT && !sigsys_received);
		(void) sigaction(SIGSYS, &former_action, NULL);
	}
#endif
	is_known = true;
	return is_usable;
}

/* With ENOSYS if PRoot can't use it.  */
static int l2s_renameat2(const char *old_path, const char *new_path, unsigned int flags)
{
#ifdef SYS_renameat2
	const char *old_name;
	const char *new_name;
	int old_dir_fd;
	int new_dir_fd;

	if (can_use_renameat2()) {
		if (l2s_entry(old_path, &old_dir_fd, &old_name) < 0)
			return -1;
		if (l2s_entry(new_path, &new_dir_fd, &new_name) < 0)
			return -1;

		return syscall(SYS_renameat2, old_dir_fd < 0 ? AT_FDCWD : old_dir_fd, old_name,
			new_dir_fd < 0 ? AT_FDCWD : new_dir_fd, new_name, flags);
	}
#endif
	errno = ENOSYS;
	return -1;
}

/* Whether PRoot holds the lock lock_chains() takes.  */
static bool chains_are_locked;

/* The last directory lock_chains() has waited for in vain, and the time
 * until which it doesn't wait as long for it again.  */
static struct {
	dev_t device;
	ino_t inode;
	time_t end;
} held_directory;

/**
 * Lock the chains that are kept in the directory of @path, a host path.
 * A change of a link count takes several steps, and other PRoot
 * processes may use the same rootfs: two of them that changed the count
 * of the same file at the same time lost one of these changes, or the
 * file itself.
 *
 * PRoot never waits for anything while it holds this lock.  A tracee can
 * hold it for as long as it wants though, with flock(1) on this
 * directory, and it may even need PRoot to go on: this function gives up
 * after 1000 attempts.  This usually takes 0.2 seconds, but longer if
 * the timer slack of PRoot was raised.  For the next second or two, it
 * gives up after 30 attempts then: a tracee may remove many names in
 * this directory, but another PRoot may also hold the lock by now, it
 * only does for a moment.
 *
 * This function returns a descriptor for unlock_chains(), or -1 if the
 * lock couldn't be taken.
 */
static int lock_chains(const char path[PATH_MAX])
{
	char directory[PATH_MAX];
	struct timespec now = { 0 };
	struct stat statl;
	const char *name;
	const char *slash;
	bool is_held;
	int dir_fd;
	int fd;
	int i;

	if (l2s_entry(path, &dir_fd, &name) < 0)
		return -1;

	if (dir_fd < 0) {
		slash = strrchr(path, '/');
		if (slash == NULL)
			return -1;
		snprintf(directory, PATH_MAX, "%.*s/", (int) (slash - path), path);
	}
	else
		strcpy(directory, ".");

	fd = openat(dir_fd < 0 ? AT_FDCWD : dir_fd, directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (fd < 0)
		return -1;

	is_held = (   held_directory.end != 0
		   && clock_gettime(CLOCK_MONOTONIC, &now) == 0
		   && now.tv_sec < held_directory.end
		   && fstat(fd, &statl) == 0
		   && statl.st_dev == held_directory.device
		   && statl.st_ino == held_directory.inode);

	for (i = 0; i < (is_held ? 30 : 1000); i++) {
		if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
			if (is_held)
				held_directory.end = 0;
			chains_are_locked = true;
			return fd;
		}
		if (errno != EWOULDBLOCK && errno != EINTR)
			break;
		usleep(100);
	}

	if (   i == 1000
	    && clock_gettime(CLOCK_MONOTONIC, &now) == 0
	    && fstat(fd, &statl) == 0) {
		held_directory.device = statl.st_dev;
		held_directory.inode = statl.st_ino;
		held_directory.end = now.tv_sec + 2;
	}

	close(fd);
	return -1;
}

static void unlock_chains(int fd)
{
	if (fd < 0)
		return;

	close(fd);
	chains_are_locked = false;
}

/**
 * Copy the contents of the @symlink into @value (nul terminated).
 * This function returns -errno if an error occured, otherwise 0.
 */
static int my_readlink(const char symlink[PATH_MAX], char value[PATH_MAX])
{
	const char *name;
	int dir_fd;
	ssize_t size;

	if (l2s_entry(symlink, &dir_fd, &name) < 0)
		return -errno;

	size = (dir_fd < 0)
		? readlink(symlink, value, PATH_MAX)
		: readlinkat(dir_fd, name, value, PATH_MAX);
	if (size < 0)
		return -errno;
	if (size >= PATH_MAX)
		return -ENAMETOOLONG;
	value[size] = '\0';

	return 0;
}

/**
 * Check whether @sysnum is a syscall that returns a descriptor on the
 * file it is given the path of.
 */
static bool is_open_syscall(Sysnum sysnum)
{
	switch (sysnum) {
	case PR_creat:
	case PR_open:
	case PR_openat:
	case PR_openat2:
		return true;

	default:
		return false;
	}
}

/**
 * Tell whether @sysnum belongs to the stat(2) family.
 */
static bool is_stat_syscall(Sysnum sysnum)
{
	switch (sysnum) {
	case PR_fstatat64:
	case PR_lstat:
	case PR_lstat64:
	case PR_newfstatat:
	case PR_stat:
	case PR_stat64:
	case PR_statx:
		return true;

	default:
		return false;
	}
}

/**
 * The highest link count, c.f. get_link_count().
 */
#define MAX_LINK_COUNT 999999999

/**
 * Return the link count recorded in the name of @host_path, a file this
 * extension has moved into the l2s directory, that is,
 * "<PREFIX><name><NNNN>.<count>" where <NNNN> is the suffix of its
 * intermediate and <count> is written with 4 digits at least -- 5 from
 * 10000 links on -- and 9 at most, so it fits an int.  This function
 * returns -1 if @host_path is not named that way.
 *
 * The count is padded to 4 digits, never more, so a longer one doesn't
 * start with 0: that is the intermediate of a file named like a final
 * one -- that the tracee copied, typically.  The intermediate of
 * ".l2s.a0001.0003" is ".l2s..l2s.a0001.00030001", which was taken for
 * a file with 30001 links.
 */
static int get_link_count(const char *host_path)
{
	const char *name;
	const char *dot;
	size_t length;
	size_t i;
	int count;

	name = strrchr(host_path, '/');
	if (name == NULL)
		return -1;
	name++;

	if (strncmp(name, PREFIX, strlen(PREFIX)) != 0)
		return -1;

	/* Note: PREFIX ends with a dot, hence there's one.  */
	dot = strrchr(name, '.');
	if ((size_t) (dot - name) < strlen(PREFIX) + 4)
		return -1;

	/* Not "dot[-i]": -i is a huge unsigned offset, clang 21 then
	 * assumes dot is NULL, and PRoot crashes.  */
	for (i = 1; i <= 4; i++) {
		if (!isdigit((unsigned char) *(dot - i)))
			return -1;
	}

	length = strlen(dot + 1);
	if (length < 4 || length > 9 || (length > 4 && dot[1] == '0'))
		return -1;

	count = 0;
	for (i = 1; i <= length; i++) {
		if (!isdigit((unsigned char) dot[i]))
			return -1;
		count = count * 10 + (dot[i] - '0');
	}

	return count;
}

/**
 * Check whether @host_path names a file this extension has moved into
 * the l2s directory, c.f. get_link_count().
 */
static bool is_l2s_file(const char *host_path)
{
	return get_link_count(host_path) >= 0;
}

/**
 * Copy in @new_final the name the file @final -- c.f. get_link_count()
 * -- has once its link count is @link_count.  This function returns
 * -errno if an error occured, otherwise 0.
 */
static int name_link_count(const char final[PATH_MAX], int link_count, char new_final[PATH_MAX])
{
	int length;
	int status;

	/* The count is rewritten as a whole, rather than its last 4
	 * characters, since it gains or loses a digit at 10000.  */
	length = strrchr(final, '.') + 1 - final;

	status = snprintf(new_final, PATH_MAX, "%.*s%04d", length, final, link_count);
	if (status < 0 || status >= PATH_MAX)
		return -ENAMETOOLONG;

	return 0;
}

/**
 * Tell whether @link -- a host path -- is the intermediate that points
 * to @final, a file this extension has moved into the l2s directory,
 * that is, whether they are named "<PREFIX><name><NNNN>" and
 * "<PREFIX><name><NNNN>.<count>" -- c.f. get_link_count().
 */
static bool is_intermediate_of(const char *link, const char *final)
{
	const char *link_name;
	const char *final_name;
	size_t length;

	link_name = strrchr(link, '/');
	final_name = strrchr(final, '/');
	if (link_name == NULL || final_name == NULL)
		return false;
	link_name++;
	final_name++;

	length = strlen(link_name);
	return (strncmp(link_name, PREFIX, strlen(PREFIX)) == 0
		&& strncmp(final_name, link_name, length) == 0
		&& final_name[length] == '.'
		&& is_l2s_file(final));
}

/**
 * Tell whether the host paths @path1 and @path2 spell the same
 * directory, c.f. in_same_directory().
 */
static bool have_same_directory_name(const char *path1, const char *path2)
{
	const char *slash1 = strrchr(path1, '/');
	const char *slash2 = strrchr(path2, '/');

	return (slash1 != NULL && slash2 != NULL
		&& slash1 - path1 == slash2 - path2
		&& strncmp(path1, path2, slash1 - path1) == 0);
}

/**
 * Tell whether the host path @path names one of the final files the
 * intermediate @intermediate may point to, c.f. get_link_count().
 */
static bool is_final_name_of(const char *path, const char *intermediate)
{
	size_t length = strlen(intermediate);

	return (strncmp(path, intermediate, length) == 0
		&& path[length] == '.'
		&& get_link_count(path) >= 0);
}

/**
 * Replace the symbolic link @path -- a host path -- with one that points
 * to @target, all at once.  This function returns -errno if an error
 * occured, otherwise 0.
 */
static int replace_symlink(const char path[PATH_MAX], const char target[PATH_MAX])
{
	char temporary[PATH_MAX];
	const char *slash;
	int status;
	int i;

	slash = strrchr(path, '/');
	if (slash == NULL)
		return -EINVAL;

	for (i = 0; ; i++) {
		if (i >= 100)
			return -EEXIST;

		status = snprintf(temporary, PATH_MAX, "%.*s/%srepair.%d.%d",
				(int) (slash - path), path, PREFIX, (int) getpid(), i);
		if (status < 0 || status >= PATH_MAX)
			return -ENAMETOOLONG;

		if (l2s_symlink(target, temporary) == 0)
			break;
		if (errno != EEXIST)
			return -errno;
	}

	if (l2s_rename(temporary, path) < 0) {
		status = -errno;
		(void) l2s_unlink(temporary);
		return status;
	}

	return 0;
}

/**
 * Tell whether the symbolic link @path -- a host path -- is one that
 * replace_symlink() has left because PRoot was killed.  The names of
 * intermediates end with 4 digits, no other link is named like that.
 */
static bool is_temporary_link(const char path[PATH_MAX])
{
	char target[PATH_MAX];
	const char *name;
	int number;
	int pid;
	char end;

	name = strrchr(path, '/');
	if (name == NULL || sscanf(name, "/" PREFIX "repair.%d.%2d%c", &pid, &number, &end) != 2)
		return false;

	if (my_readlink(path, target) < 0)
		return false;

	name = strrchr(target, '/');
	return name != NULL && strncmp(name + 1, PREFIX, strlen(PREFIX)) == 0;
}

/* When a link count has last changed, in seconds, or 0 if none did.  PRoot
 * only knows about its own changes, and about those of another one that
 * made a tracee miss its file.  */
static time_t last_change;

static time_t get_seconds(void)
{
	struct timespec now;

	return clock_gettime(CLOCK_MONOTONIC_COARSE, &now) == 0 ? now.tv_sec : 0;
}

/**
 * Give @final, the file of the chain of @intermediate, the name that
 * records @link_count, and have @intermediate point to it.
 *
 * PRoot can be killed between these two steps -- Android does it when it
 * is short of memory -- and another PRoot can look for the file then:
 * c.f. repair_intermediate().
 *
 * This function returns -EEXIST if there's something else at the new
 * name, that rename(2) would replace -- what's left of a broken chain,
 * since a new one only checks the name it gets for 2 links, or a file
 * the tracee named like that -- -errno if another error occured,
 * otherwise 0.
 */
static int set_link_count(Tracee *tracee, const char intermediate[PATH_MAX],
			const char final[PATH_MAX], int link_count)
{
	char new_final[PATH_MAX];
	struct stat statl;
	int status;

	status = name_link_count(final, link_count, new_final);
	if (status < 0)
		return status;

	if (l2s_lstat(new_final, &statl) == 0)
		return -EEXIST;
	if (errno != ENOENT)
		return -errno;

	if (l2s_rename(final, new_final) < 0)
		return -errno;
	last_change = get_seconds();

	status = notify_extensions(tracee, LINK2SYMLINK_RENAME, (intptr_t) final, (intptr_t) new_final);
	if (status >= 0)
		status = replace_symlink(intermediate, new_final);

	/* Otherwise all the names of the file would be dangling.  */
	if (status < 0 && l2s_rename(new_final, final) == 0)
		(void) notify_extensions(tracee, LINK2SYMLINK_RENAME, (intptr_t) new_final, (intptr_t) final);

	return status;
}

/**
 * The intermediates that were looked for in vain, c.f.
 * find_moved_intermediate(): the faked hard links that point to them
 * are dangling for good -- their chain was removed along with the
 * directory of the first name of their file, typically -- and they
 * would be looked for again at each use of these links.  An entry is
 * replaced by the next one that hashes the same.
 */
#define LOST_INTERMEDIATES_SIZE 256

static char *lost_intermediates[LOST_INTERMEDIATES_SIZE];

static size_t hash_lost_intermediate(const char *intermediate)
{
	size_t hash = 5381;

	while (*intermediate != '\0')
		hash = hash * 33 + (unsigned char) *intermediate++;

	return hash % LOST_INTERMEDIATES_SIZE;
}

static bool is_lost_intermediate(const char *intermediate)
{
	const char *entry = lost_intermediates[hash_lost_intermediate(intermediate)];

	return entry != NULL && strcmp(entry, intermediate) == 0;
}

static void remember_lost_intermediate(const char *intermediate)
{
	size_t index = hash_lost_intermediate(intermediate);
	char *copy;

	copy = strdup(intermediate);
	if (copy == NULL)
		return;

	free(lost_intermediates[index]);
	lost_intermediates[index] = copy;
}

/**
 * Copy in @final the host path the file of the chain of @intermediate
 * has for @link_count links: they are always next to each other.  This
 * function returns false if it isn't there.
 */
static bool find_final(const char intermediate[PATH_MAX], int link_count, char final[PATH_MAX])
{
	struct stat statl;
	int status;

	status = snprintf(final, PATH_MAX, "%s.%04d", intermediate, link_count);
	if (status < 0 || status >= PATH_MAX)
		return false;

	return l2s_lstat(final, &statl) == 0 && !S_ISLNK(statl.st_mode);
}

/**
 * Copy in @moved the host path of the final file the intermediate
 * @intermediate pointed to at @final, a path that is gone: their
 * directory was renamed, or a set_link_count() was interrupted.  The
 * count differs by one then, or by a few more when several PRoots
 * changed it without the lock.  This function returns false if the file
 * isn't there, or if two of them are equally close.
 */
static bool find_moved_final(const char intermediate[PATH_MAX], const char final[PATH_MAX],
			char moved[PATH_MAX])
{
	char lower[PATH_MAX];
	int link_count = get_link_count(final);
	bool is_higher;
	bool is_lower;
	int i;

	if (find_final(intermediate, link_count, moved))
		return true;

	for (i = 1; i <= 4; i++) {
		is_higher = find_final(intermediate, link_count + i, moved);
		is_lower = find_final(intermediate, link_count - i, lower);
		if (is_lower)
			strcpy(moved, lower);
		if (is_higher || is_lower)
			return is_higher != is_lower;
	}

	return false;
}

/**
 * Point @intermediate to where its file is now, c.f. find_moved_final(),
 * if it isn't at @final, its current content, and copy this new path in
 * @final.
 */
static void repair_intermediate(const char intermediate[PATH_MAX], char final[PATH_MAX])
{
	char content[PATH_MAX];
	char moved[PATH_MAX];
	struct stat statl;
	int lock = -1;

	if (l2s_lstat(final, &statl) == 0 || (errno != ENOENT && errno != ENOTDIR))
		return;

	/* Another PRoot may be changing the count right now, look again
	 * once it is done.  */
	if (!chains_are_locked)
		lock = lock_chains(intermediate);

	if (   my_readlink(intermediate, content) == 0
	    && is_intermediate_of(intermediate, content)
	    && find_moved_final(intermediate, content, moved)) {
		/* Without the lock, the file may already have another
		 * name.  */
		if (chains_are_locked && strcmp(moved, content) != 0)
			(void) replace_symlink(intermediate, moved);
		strcpy(final, moved);
	}

	unlock_chains(lock);
}

/**
 * Copy in @moved the host path of the intermediate the faked hard link
 * @link pointed to at @intermediate, a path that is gone, once a
 * directory was renamed.  This directory is the topmost one of
 * @intermediate that is gone, and @link was moved along with it when its
 * new name is @link's own directory or one of its ancestors: the
 * intermediate lies below it, as it did below the former name.  An
 * intermediate found there must point to the final file of the one that
 * was at @intermediate, at its former path or at its new one.  This
 * function returns false if there's none.
 */
static bool find_moved_intermediate(const char link[PATH_MAX], const char intermediate[PATH_MAX],
				char moved[PATH_MAX])
{
	char directory[PATH_MAX];
	char content[PATH_MAX];
	struct stat statl;
	const char *below;
	char *slash;
	size_t depth;
	int status;

	/* @below: what lies below the deepest directory of
	 * @intermediate that is left.  */
	strcpy(directory, intermediate);
	slash = strrchr(directory, '/');
	for (depth = 0; ; depth++) {
		if (slash == NULL || depth >= 16)
			return false;

		if (slash == directory) {
			below = intermediate + 1;
			break;
		}

		*slash = '\0';
		if (lstat(directory, &statl) == 0) {
			below = intermediate + strlen(directory) + 1;
			break;
		}
		if (errno != ENOENT && errno != ENOTDIR)
			return false;

		slash = strrchr(directory, '/');
	}

	/* The first component is the former name of the directory that
	 * was renamed, unless the intermediate itself is all that's
	 * gone.  */
	slash = strchr(below, '/');
	if (slash != NULL)
		below = slash + 1;

	strcpy(directory, link);
	slash = strrchr(directory, '/');
	for (depth = 0; slash != NULL && depth < 16; depth++) {
		*slash = '\0';

		status = snprintf(moved, PATH_MAX, "%s/%s", directory, below);
		if (status < 0 || status >= PATH_MAX)
			return false;

		if (   strcmp(moved, intermediate) != 0
		    && l2s_lstat(moved, &statl) == 0
		    && S_ISLNK(statl.st_mode)
		    && my_readlink(moved, content) == 0
		    && (is_final_name_of(content, intermediate) || is_final_name_of(content, moved)))
			return true;

		if (directory[0] == '\0')
			break;
		slash = strrchr(directory, '/');
	}

	return false;
}

/**
 * Point the faked hard link -- or the intermediate -- @path, a host
 * path, to where what it points to is now, if a directory was renamed
 * since, c.f. find_moved_intermediate(), or if its file was, c.f.
 * repair_intermediate(), and copy this new path in @target, its current
 * content.  They record absolute host paths, so "mv dir newdir" left
 * every faked hard link in it dangling, unless PROOT_L2S_DIR was set:
 * the data was out of reach, and its chain was taken for a broken one.
 * The new path is used even when @path can't be updated, a directory
 * that isn't writable typically.  The faked hard links that were not
 * moved along with their chain are left dangling.
 */
static void repair_chain_link(const char path[PATH_MAX], char target[PATH_MAX])
{
	char moved[PATH_MAX];
	const char *name;
	struct stat statl;

	name = strrchr(target, '/');
	if (name == NULL || strncmp(name + 1, PREFIX, strlen(PREFIX)) != 0)
		return;

	if (is_intermediate_of(path, target)) {
		repair_intermediate(path, target);
		return;
	}

	/* Nothing to check for the usual links -- next to their
	 * intermediate -- nor for the ones into the l2s directory.  */
	if (have_same_directory_name(path, target))
		return;

	if (   get_l2s_directory()
	    && strncmp(target, l2s_directory, l2s_directory_length) == 0
	    && target[l2s_directory_length] == '/')
		return;

	if (l2s_lstat(target, &statl) == 0 || (errno != ENOENT && errno != ENOTDIR))
		return;

	if (is_lost_intermediate(target))
		return;

	if (!find_moved_intermediate(path, target, moved)) {
		remember_lost_intermediate(target);
		return;
	}

	(void) replace_symlink(path, moved);
	strcpy(target, moved);
}

/**
 * Copy the content of the symbolic link @path -- a faked hard link or
 * an intermediate, a host path -- in @target, as my_readlink() does,
 * once it is repaired if needed, c.f. repair_chain_link().  This
 * function returns -errno if an error occured, otherwise 0.
 */
static int read_chain_link(const char path[PATH_MAX], char target[PATH_MAX])
{
	int status;

	status = my_readlink(path, target);
	if (status < 0)
		return status;

	repair_chain_link(path, target);

	return 0;
}

/**
 * Tell whether @target -- a host path, what the faked hard link or the
 * intermediate @link points to -- belongs to the guest of @tracee, that
 * is, whether it lies in its rootfs, in a binding or in the l2s
 * directory.  These links record absolute host paths, so the ones in a
 * copy of a rootfs still point to the chains of the original.
 *
 * What counts is where @target really leads: the kernel is going to
 * follow each symbolic link in this path on the host, and the tracee can
 * make one that leads anywhere, in place of the l2s directory as well.
 */
static bool belongs_to_guest(const Tracee *tracee, const char link[PATH_MAX],
			const char target[PATH_MAX])
{
	char directory[PATH_MAX];
	char path[PATH_MAX];
	const char *name;
	size_t length;

	name = strrchr(target, '/');
	if (target[0] != '/' || name == NULL)
		return false;

	/* The usual case: @link belongs to the guest, and its path is
	 * canonicalized.  */
	if (have_same_directory_name(link, target))
		return true;

	/* The directory of "/name" is "/".  */
	length = (name == target ? 1 : name - target);
	memcpy(directory, target, length);
	directory[length] = '\0';

	if (realpath(directory, path) == NULL) {
		/* The tracee can't reach it either, but its former path
		 * tells whose chain this was.  One with ".." was not made
		 * by this extension.  */
		if (strstr(target, "/../") != NULL)
			return false;
		strcpy(path, directory);
	}

	if (get_l2s_directory() && strcmp(path, real_l2s_directory) == 0)
		return true;

	length = strlen(path);
	if (length + strlen(name) >= PATH_MAX)
		return false;
	strcpy(path + (length == 1 ? 0 : length), name);

	return belongs_to_guestfs(tracee, path) || get_path_binding(tracee, HOST, path) != NULL;
}

/**
 * Copy in @intermediate the path of the intermediate the faked hard
 * link @link -- a host path -- points to.  This function returns
 * -errno if @link is not a faked hard link, or if it leads out of the
 * guest of @tracee: it is an ordinary, dangling symbolic link then, and
 * the count of this foreign chain must not change along with the names
 * of this guest.  Otherwise it returns 0.
 */
static int read_faked_hard_link(const Tracee *tracee, const char link[PATH_MAX],
				char intermediate[PATH_MAX])
{
	const char *name;
	int status;

	status = read_chain_link(link, intermediate);
	if (status < 0)
		return status;

	name = strrchr(intermediate, '/');
	if (name == NULL)
		return -EINVAL;
	name++;

	if (strncmp(name, PREFIX, strlen(PREFIX)) != 0)
		return -EINVAL;

	if (!belongs_to_guest(tracee, link, intermediate))
		return -EINVAL;

	return 0;
}

/**
 * Copy in @final the path of the file the faked hard link @link -- a
 * host path -- refers to.  An intermediate is resolved the same way:
 * it is left out of the listings of its directory, c.f.
 * handle_getdents_exit(), so the tracee reaches one only by its name --
 * one an archive made by an older PRoot recorded, for instance -- and
 * it is one more name of that file then, as it is to the stat(2)
 * family, c.f. handle_sysexit_end().  As the symbolic link it is,
 * tar(1) failed to open(2) it with O_NOFOLLOW.  This function returns
 * -errno if @link is neither a faked hard link nor an intermediate, if
 * it is a broken one, or if it leads out of the guest of @tracee,
 * otherwise 0.
 */
static int resolve_faked_hard_link(const Tracee *tracee, const char link[PATH_MAX],
				char final[PATH_MAX])
{
	char intermediate[PATH_MAX];
	int status;

	status = read_faked_hard_link(tracee, link, intermediate);
	if (status < 0)
		return status;

	status = read_chain_link(intermediate, final);
	if (status == 0)
		return belongs_to_guest(tracee, intermediate, final) ? 0 : -EINVAL;
	if (status != -EINVAL || !is_intermediate_of(link, intermediate))
		return status;

	strcpy(final, intermediate);
	return 0;
}

/**
 * Copy in @final the path of the file the @intermediate -- a host path
 * -- points to.  This function returns -errno if @intermediate can't be
 * read, -ENOENT if it doesn't point to a file named with a link count,
 * that is, if the chain is broken, or if this file doesn't belong to the
 * guest of @tracee, otherwise 0.
 */
static int read_intermediate(const Tracee *tracee, const char intermediate[PATH_MAX],
			char final[PATH_MAX])
{
	int status;

	status = read_chain_link(intermediate, final);
	if (status < 0)
		return status;

	/* Not a chain this extension made: there is no count to read in
	 * this name, and nothing to rename or to delete on its behalf.  */
	if (!is_l2s_file(final) || !belongs_to_guest(tracee, intermediate, final))
		return -ENOENT;

	return 0;
}

/**
 * Tell whether the host paths @path1 and @path2 lie in the same
 * directory.  They are compared as strings first; a directory can be
 * spelled in more than one way though -- the new name given to link(2)
 * can keep a "." component, for instance -- hence the identity of both
 * directories when the strings differ.
 */
static bool in_same_directory(const char *path1, const char *path2)
{
	char directory1[PATH_MAX];
	char directory2[PATH_MAX];
	struct stat stat1;
	struct stat stat2;
	const char *slash1;
	const char *slash2;
	size_t length1;
	size_t length2;

	slash1 = strrchr(path1, '/');
	slash2 = strrchr(path2, '/');
	if (slash1 == NULL || slash2 == NULL)
		return false;

	length1 = slash1 - path1;
	length2 = slash2 - path2;
	if (length1 == length2 && strncmp(path1, path2, length1) == 0)
		return true;

	/* The directory of "/name" is "/".  */
	length1 = (length1 == 0 ? 1 : length1);
	length2 = (length2 == 0 ? 1 : length2);

	memcpy(directory1, path1, length1);
	directory1[length1] = '\0';
	memcpy(directory2, path2, length2);
	directory2[length2] = '\0';

	if (stat(directory1, &stat1) < 0 || stat(directory2, &stat2) < 0)
		return false;

	return stat1.st_dev == stat2.st_dev && stat1.st_ino == stat2.st_ino;
}

/**
 * Tell whether the host paths @path1 and @path2 name the same entry of
 * the same directory, however they spell it, c.f. in_same_directory().
 */
static bool is_same_entry(const char *path1, const char *path2)
{
	const char *name1;
	const char *name2;

	if (strcmp(path1, path2) == 0)
		return true;

	name1 = strrchr(path1, '/');
	name2 = strrchr(path2, '/');

	return (name1 != NULL && name2 != NULL
		&& strcmp(name1, name2) == 0
		&& in_same_directory(path1, path2));
}

/**
 * Tell whether @path -- a host path -- is the final file of a chain this
 * extension made, that is, whether the intermediate its name starts
 * with points to it, c.f. is_internal_file().
 */
static bool is_final_file(const char path[PATH_MAX])
{
	char intermediate[PATH_MAX];
	char target[PATH_MAX];
	size_t length;

	if (!is_l2s_file(path))
		return false;

	length = strrchr(path, '.') - path;
	memcpy(intermediate, path, length);
	intermediate[length] = '\0';

	if (read_chain_link(intermediate, target) < 0)
		return false;

	return is_same_entry(target, path);
}

/**
 * Tell whether @path -- a host path, @type being its d_type or
 * DT_UNKNOWN -- is the intermediate or the final file of a chain this
 * extension made, that is, no name of any file to the tracee.  These
 * are left out of the listings of their directory, c.f.
 * handle_getdents_exit().  Each half of a chain has to point to the
 * other, next to it: otherwise the chain is broken -- its other half
 * was removed, or the directory was renamed since the intermediate
 * recorded its path -- and what's left of it is shown to the tracee,
 * that has no other way to remove it.  What an interrupted change of a
 * chain has left is internal too, c.f. is_temporary_link().
 */
static bool is_internal_file(const char path[PATH_MAX], unsigned char type)
{
	char target[PATH_MAX];
	const char *name;
	struct stat statl;

	name = strrchr(path, '/');
	if (name == NULL || strncmp(name + 1, PREFIX, strlen(PREFIX)) != 0)
		return false;

	if (type == DT_UNKNOWN) {
		if (l2s_lstat(path, &statl) < 0)
			return false;
		type = IFTODT(statl.st_mode);
	}

	if (type != DT_LNK)
		return is_final_file(path);

	if (is_temporary_link(path))
		return true;

	/* An intermediate points to its own name followed by the link
	 * count of its file.  */
	if (   read_chain_link(path, target) < 0
	    || !is_intermediate_of(path, target)
	    || !in_same_directory(path, target))
		return false;

	return l2s_lstat(target, &statl) == 0 && !S_ISLNK(statl.st_mode);
}

/**
 * Same as is_internal_file(), for an entry of a listing the kernel has
 * just made: the link count of its file may have changed since, or be
 * about to change.  So look at it again once no PRoot is changing it.
 * What is gone by then was a former name of the file.
 */
static bool is_internal_entry(const char path[PATH_MAX], unsigned char type)
{
	const char *name;
	struct stat statl;
	bool is_internal;
	int lock;

	name = strrchr(path, '/');
	if (name == NULL || strncmp(name + 1, PREFIX, strlen(PREFIX)) != 0)
		return false;

	if (is_internal_file(path, type))
		return true;

	lock = lock_chains(path);

	if (l2s_lstat(path, &statl) < 0)
		is_internal = (errno == ENOENT);
	else
		is_internal = is_internal_file(path, DT_UNKNOWN);

	unlock_chains(lock);

	return is_internal;
}

/**
 * Tell whether the host path @link is named like the intermediate
 * @intermediate or one of the final files it may point to, next to it,
 * c.f. get_link_count(), that is, whether it is a name this extension
 * needs for the chain of @intermediate.
 */
static bool is_name_of_chain(const char link[PATH_MAX], const char intermediate[PATH_MAX])
{
	const char *intermediate_name;
	const char *link_name;
	size_t length;

	/* Note: both names keep their slash.  */
	link_name = strrchr(link, '/');
	intermediate_name = strrchr(intermediate, '/');
	if (link_name == NULL || intermediate_name == NULL)
		return false;

	length = strlen(intermediate_name);
	if (strncmp(link_name, intermediate_name, length) != 0)
		return false;

	if (link_name[length] != '\0' && (link_name[length] != '.' || get_link_count(link) < 0))
		return false;

	return in_same_directory(link, intermediate);
}

/**
 * Copy in @intermediate the path of the intermediate that points to
 * @final, a file this extension has moved into the l2s directory, c.f.
 * get_link_count().  This function returns -errno if there's none,
 * otherwise 0.
 */
static int find_intermediate(const Tracee *tracee, const char final[PATH_MAX],
			char intermediate[PATH_MAX])
{
	char pointee[PATH_MAX];
	struct stat statf;
	struct stat statp;
	size_t length;
	int status;

	/* "<PREFIX><name><NNNN>" lies next to "<PREFIX><name><NNNN>.<count>".  */
	length = strrchr(final, '.') - final;
	memcpy(intermediate, final, length);
	intermediate[length] = '\0';

	status = read_intermediate(tracee, intermediate, pointee);
	if (status < 0)
		return status;

	/* The same file, whatever the path spells.  */
	if (stat(final, &statf) < 0 || stat(pointee, &statp) < 0)
		return -errno;
	if (statf.st_dev != statp.st_dev || statf.st_ino != statp.st_ino)
		return -ENOENT;

	return 0;
}

/**
 * Remember that the descriptor @fd of the process @pid was opened
 * through the faked hard link @link (a host path).
 */
static void remember_fd(pid_t pid, int fd, const char link[PATH_MAX])
{
	size_t index;
	size_t slot;
	char *copy;

	/* Reuse the entry of this very descriptor, if any, in order to
	 * not fill the cache with stale duplicates.  */
	slot = FD_CACHE_SIZE;
	for (index = 0; index < FD_CACHE_SIZE; index++) {
		if (fd_cache[index].link != NULL
		    && fd_cache[index].pid == pid
		    && fd_cache[index].fd == fd) {
			slot = index;
			break;
		}
	}

	if (slot == FD_CACHE_SIZE) {
		slot = fd_cache_index;
		fd_cache_index = (fd_cache_index + 1) % FD_CACHE_SIZE;
	}

	/* Note: entries live as long as PRoot does, they are not talloc'ed
	 * from any tracee -- descriptors outlive the process that opened
	 * them, and threads don't share their pid.  */
	copy = strdup(link);
	if (copy == NULL)
		return;

	free(fd_cache[slot].link);
	fd_cache[slot].link = copy;
	fd_cache[slot].pid  = pid;
	fd_cache[slot].fd   = fd;
}

/**
 * Return the faked hard link that leads to @host_path -- a file of the
 * l2s directory -- among the descriptors remembered for the process
 * @pid, or NULL if there's none.  Entries of @pid are tried before the
 * ones of other processes, and the entry of the descriptor @fd itself
 * before any other of its process.
 *
 * Descriptor numbers can't be relied on alone: shells open a redirected
 * file on a high descriptor then dup2(2) it onto the expected one, so
 * the number PRoot saw at open(2) isn't the one that is read later on.
 * Likewise threads and children don't share their pid with the process
 * that opened the file.  Whatever the entry, it is only returned when it
 * still resolves to @host_path, so a stale one is never reported.
 */
static const char *recall_fd(const Tracee *tracee, pid_t pid, int fd,
			const char host_path[PATH_MAX])
{
	const char *best = NULL;
	int best_rank = 3;
	char final[PATH_MAX];
	size_t index;

	for (index = 0; index < FD_CACHE_SIZE; index++) {
		int rank;

		if (fd_cache[index].link == NULL)
			continue;

		if (fd_cache[index].pid == pid)
			rank = (fd_cache[index].fd == fd ? 0 : 1);
		else
			rank = (fd_cache[index].fd == fd ? 2 : 3);

		if (rank >= best_rank)
			continue;

		if (resolve_faked_hard_link(tracee, fd_cache[index].link, final) < 0)
			continue;
		if (strcmp(final, host_path) != 0)
			continue;

		best = fd_cache[index].link;
		best_rank = rank;
		if (rank == 0)
			break;
	}

	return best;
}

/**
 * Report in @state the name its tracee used to open the file its
 * descriptor refers to, instead of the name this file was given in the
 * l2s directory.
 */
static void readlink_proc_fd(const Tracee *tracee, struct readlink_proc_fd_state *state)
{
	const char *link;

	/* Only files that live in the l2s directory are reported by the
	 * kernel under a name no tracee ever used.  */
	if (!is_l2s_file(state->host_path))
		return;

	/* Descriptor numbers get reused and links get removed: the name
	 * returned is ensured to lead to this very file.  */
	link = recall_fd(tracee, state->pid, state->fd, state->host_path);
	if (link == NULL)
		return;

	strcpy(state->host_path, link);
	state->substituted = true;
}

/**
 * Remember @link -- a host path whose content is @referee -- if it is
 * a faked hard link, that is, if it points to the intermediate of a
 * file of the l2s directory.  The canonicalization of a single path
 * can dereference several links before it reaches such a file:
 * ordinary symbolic links first -- "/usr/bin/uname" ->
 * "../lib/cargo/bin/coreutils/uname" on Ubuntu -- then the faked hard
 * link itself, then its intermediate.  The name to report is the one
 * of the faked hard link, just like the kernel reports the name of the
 * real hard link a path leads to, whatever symbolic links were
 * followed before.
 */
static void remember_dereferenced_link(Extension *extension, const char *link, const char *referee)
{
	Link2SymlinkConfig *config;
	const char *link_name;
	const char *name;
	size_t length;
	size_t i;

	name = strrchr(referee, '/');
	name = (name == NULL ? referee : name + 1);

	if (strncmp(name, PREFIX, strlen(PREFIX)) != 0)
		return;

	/* Both a faked hard link and its intermediate point to a name
	 * that starts with PREFIX, but only the intermediate points to
	 * its own name followed by the link count: "<name>.<NNNN>", with
	 * more digits from 10000 links on.  */
	link_name = strrchr(link, '/');
	link_name = (link_name == NULL ? link : link_name + 1);
	length = strlen(link_name);

	if (   strlen(name) >= length + 5
	    && strncmp(name, link_name, length) == 0
	    && name[length] == '.') {
		for (i = length + 1; isdigit((unsigned char) name[i]); i++)
			;
		if (name[i] == '\0')
			return;
	}

	/* Nor is an ordinary symbolic link to such a name one, c.f.
	 * read_faked_hard_link().  */
	if (!belongs_to_guest(TRACEE(extension), link, referee))
		return;

	config = get_config(extension, true);
	if (config == NULL)
		return;

	strcpy(config->dereferenced_link, link);
}

/**
 * Return the host path of the faked hard link the path being translated
 * went through to reach @host_path -- a file of the l2s directory --, or
 * NULL if there's none.
 */
static const char *l2s_link_to_host_path(Extension *extension, const char host_path[PATH_MAX])
{
	Link2SymlinkConfig *config;
	char final[PATH_MAX];

	if (!is_l2s_file(host_path))
		return NULL;

	config = get_config(extension, false);
	if (config == NULL || config->dereferenced_link[0] == '\0')
		return NULL;

	/* Ensure this link is indeed a faked hard link to this very file:
	 * the tracee may have named the l2s file directly.  */
	if (resolve_faked_hard_link(TRACEE(extension), config->dereferenced_link, final) < 0)
		return NULL;
	if (strcmp(final, host_path) != 0)
		return NULL;

	return config->dereferenced_link;
}

/**
 * Report in @state the faked hard link the program being executed was
 * reached through, rather than the file of the l2s directory PRoot
 * loads.  That link is what the kernel reports in "/proc/<PID>/exe"
 * for a real hard link, and multi-call programs -- the uutils coreutils
 * of Ubuntu -- refuse to run unless its name is the utility they were
 * invoked as.
 */
static void execve_proc_exe(Extension *extension, struct execve_proc_exe_state *state)
{
	const char *link;
	char guest_link[PATH_MAX];
	int status;

	link = l2s_link_to_host_path(extension, state->host_path);
	if (link == NULL)
		return;

	strcpy(guest_link, link);
	status = detranslate_path(TRACEE(extension), guest_link, NULL);
	if (status < 0)
		return;

	strcpy(state->guest_path, guest_link);
	state->substituted = true;
}

/**
 * Make the path @tracee's @link_target_sysarg names a symbolic link to
 * @target, the content of the ordinary symbolic link link(2) is asked to
 * link -- it doesn't follow it.  That link is left where it is: its
 * content is a path of the guest, relative to the directory of the link
 * more often than not, not the host path the files of a faked hard link
 * could be created at.  Both names are then two symbolic links with the
 * same content rather than a single one with a link count of 2; the
 * content of a symbolic link can't be changed, so this only shows in
 * their own metadata -- inode, link count, owner, times.  This function
 * returns -errno if an error occured, otherwise 0.
 */
static int link_symbolic_link(Tracee *tracee, const char target[PATH_MAX], Reg link_target_sysarg)
{
	char link[PATH_MAX];
	int status;

	/* Note: this path was already canonicalized.  */
	status = read_path(tracee, link, peek_reg(tracee, CURRENT, link_target_sysarg));
	if (status < 0)
		return status;

	if (symlink(target, link) < 0)
		return -errno;

	poke_reg(tracee, SYSARG_RESULT, 0);
	set_sysnum(tracee, PR_void);

	return 0;
}

/**
 * Same as move_and_symlink_path(), once the chains are locked.
 */
static int move_and_symlink_locked_path(Tracee *tracee, Reg sysarg, Reg link_target_sysarg)
{
	char original[PATH_MAX];
	char link[PATH_MAX];
	char intermediate[PATH_MAX];
	char new_intermediate[PATH_MAX];
	char final[PATH_MAX];
	char * name;
	struct stat statl;
	ssize_t size;
	int status;
	int link_count;
	int first_link = 1;
	bool is_exchanged;
	int intermediate_suffix = 1;

	/* Note: this path was already canonicalized.  */
	size = read_string(tracee, original, peek_reg(tracee, CURRENT, sysarg), PATH_MAX);
	if (size < 0)
		return size;
	if (size >= PATH_MAX)
		return -ENAMETOOLONG;

	/* Note: this path was already canonicalized.  */
	status = read_path(tracee, link, peek_reg(tracee, CURRENT, link_target_sysarg));
	if (status < 0)
		return status;

	status = lstat(original, &statl);

	/* linkat(AT_SYMLINK_FOLLOW) is handed the file itself, c.f. below.
	 * It may have got another name since, because another PRoot has
	 * changed its link count.  */
	if (status < 0 && errno == ENOENT && is_l2s_file(original)) {
		size = strrchr(original, '.') - original;
		memcpy(intermediate, original, size);
		intermediate[size] = '\0';

		if (read_intermediate(tracee, intermediate, original) < 0)
			return -ENOENT;
		status = lstat(original, &statl);
	}

	/* Sanity check: directories can't be linked.  */
	if (status < 0)
		return errno > 0 ? -errno : -ENOENT;
	if (S_ISDIR(statl.st_mode))
		return -EPERM;

	/* Check if it is a symbolic link.  */
	if (S_ISLNK(statl.st_mode)) {
		/* get name */
		size = read_chain_link(original, intermediate);
		if (size < 0)
			return size;

		name = strrchr(intermediate, '/');
		if (name == NULL)
			name = intermediate;
		else
			name++;

		if (   strncmp(name, PREFIX, strlen(PREFIX)) == 0
		    && belongs_to_guest(tracee, original, intermediate)) {
			first_link = 0;

			/* An intermediate named directly is one more name
			 * of its file, c.f. resolve_faked_hard_link().  */
			if (is_intermediate_of(original, intermediate))
				strcpy(intermediate, original);
		}
		else {
			/* An ordinary symbolic link used to be moved as a
			 * file, under the name its content spells, followed
			 * by the suffixes: in the directory of PRoot for a
			 * relative content, and anywhere on the host for an
			 * absolute one, out of the guest rootfs.  */
			return link_symbolic_link(tracee, intermediate, link_target_sysarg);
		}
	} else if (is_l2s_file(original) && find_intermediate(tracee, original, intermediate) == 0) {
		/* linkat(AT_SYMLINK_FOLLOW) -- what ln(1) does on Termux
		 * -- is handed the file a faked hard link stands for:
		 * PRoot dereferenced that link like any symbolic link.
		 * It is linked like the faked hard link, through its
		 * intermediate.  It used to be linked as a new file, under
		 * a name made of its own, so the count of the first chain
		 * stayed as it was.  */
		first_link = 0;
	} else {
		/* compute new name */
		name = strrchr(original,'/');
		if (name == NULL)
			name = original;
		else
			name++;

		if (get_l2s_directory()) {
			/* "<l2s>/<PREFIX><name>" plus the four digits of the
			 * suffix and the ".0002" of the final file.  The
			 * bound used to be computed from the *directory* of
			 * @original, which says nothing about the length of
			 * the name appended here: a short directory and a
			 * long name passed it and then overran these
			 * buffers.  */
			if (l2s_directory_length + strlen(PREFIX) + strlen(name) + 11 >= PATH_MAX)
				return -ENAMETOOLONG;

			/* Ask for the descriptor here, so a directory that
			 * can't be opened is reported with the reason it
			 * can't -- ENOTDIR for the symbolic link a tracee
			 * left under that name -- instead of surfacing as
			 * whichever of the operations below fails first.  */
			status = open_l2s_directory();
			if (status < 0)
				return status;

			strcpy(intermediate, l2s_directory);
			strcat(intermediate, "/");
		} else {
			if (strlen(PREFIX) + strlen(original) + 5 >= PATH_MAX)
				return -ENAMETOOLONG;

			strncpy(intermediate, original, strlen(original) - strlen(name));
			intermediate[strlen(original) - strlen(name)] = '\0';
		}
		strcat(intermediate, PREFIX);
		strcat(intermediate, name);
	}

	/* The names of the chain of this file are reserved for it: when
	 * the tracee asks for one -- it copies a tree that contained such
	 * files, typically, as they were listed until they were left out
	 * of directory listings -- it already stands for this very file.
	 * Making it a name of its own collided with the chain: link(2)
	 * failed with EEXIST when it was the intermediate or the final
	 * file, and "cp -a" then renamed another name over it, which left
	 * an intermediate that pointed to itself; any other one got
	 * replaced by the final file once the count came to the number it
	 * ends with.  */
	if (!first_link && is_name_of_chain(link, intermediate)) {
		poke_reg(tracee, SYSARG_RESULT, 0);
		set_sysnum(tracee, PR_void);
		return 0;
	}

	if (first_link) {
		/* Reserve a free intermediate by creating it, pointing to
		 * the final file the original one is about to become, since
		 * symlink(2) fails on anything in the way.  The slot used to
		 * be told free by access(2), which follows a dangling
		 * intermediate -- that of a broken chain -- so the file was
		 * moved, then left without any name when the intermediate
		 * could not be created.  The final file a broken chain left
		 * behind is not replaced either, and nothing is moved when
		 * there's no free slot left.  The suffix has 4 digits, so
		 * up to 9999 files of the same name can be linked at once:
		 * per directory, or in the whole l2s directory.  A slot
		 * whose names would include the new link is skipped too, for
		 * the reason given above.  */
		for (intermediate_suffix = 1; ; intermediate_suffix++) {
			if (intermediate_suffix > 9999)
				return -EMLINK;

			status = snprintf(final, PATH_MAX, "%s%04d.0002", intermediate, intermediate_suffix);
			if (status < 0 || status >= PATH_MAX)
				return -ENAMETOOLONG;
			sprintf(new_intermediate, "%s%04d", intermediate, intermediate_suffix);

			if (is_name_of_chain(link, new_intermediate))
				continue;

			if (l2s_lstat(final, &statl) == 0)
				continue;

			if (l2s_symlink(final, new_intermediate) == 0)
				break;

			if (errno != EEXIST)
				return -errno;
		}
		strcpy(intermediate, new_intermediate);

		/* Move the original content to the new path, and symlink the
		 * original path to the intermediate one.  This has to be done
		 * at once: if PRoot was killed in between, the file had no
		 * name anymore.  Where it isn't possible, the symbolic link
		 * at the new path is simply replaced.  */
		if (l2s_symlink(intermediate, final) < 0) {
			status = -errno;
			(void) l2s_unlink(intermediate);
			return status;
		}
		is_exchanged = (l2s_renameat2(original, final, RENAME_EXCHANGE) == 0);
		if (!is_exchanged && l2s_rename(original, final) < 0) {
			status = -errno;
			(void) l2s_unlink(final);
			(void) l2s_unlink(intermediate);
			return status;
		}
		status = notify_extensions(tracee, LINK2SYMLINK_RENAME, (intptr_t) original, (intptr_t) final);

		if (status >= 0 && !is_exchanged && symlink(intermediate, original) < 0)
			status = -errno;

		/* Otherwise put the file back where it was, unless its name
		 * was taken in the meantime.  */
		if (status < 0) {
			if (status != -EEXIST && l2s_rename(final, original) == 0) {
				(void) notify_extensions(tracee, LINK2SYMLINK_RENAME,
							(intptr_t) final, (intptr_t) original);
				(void) l2s_unlink(intermediate);
			}
			return status;
		}
	} else {
		/*Move the original content to new location, by incrementing count at end of path. */
		status = read_intermediate(tracee, intermediate, final);
		if (status < 0)
			return status;

		link_count = get_link_count(final);
		if (link_count >= MAX_LINK_COUNT)
			return -EMLINK;

		/* The count can't be recorded when its name is taken:
		 * the file can't get one more link, then.  */
		status = set_link_count(tracee, intermediate, final, link_count + 1);
		if (status == -EEXIST)
			return -EMLINK;
		if (status < 0)
			return status;
	}

	/* Perform symlink() operation within PRoot.  */
	status = 0;
	if (symlink(intermediate, link) < 0)
		status = -errno;
	if (status < 0) {
		(void) decrement_intermediate_count(tracee, original, intermediate);
		return status;
	}
	poke_reg(tracee, SYSARG_RESULT, 0);
	set_sysnum(tracee, PR_void);

	return 0;
}

/**
 * Move the path pointed to by @tracee's @sysarg to a new location,
 * symlink the original path to this new one, make @tracee's @sysarg
 * point to the new location.  This function returns -errno if an
 * error occured, otherwise 0.
 */
static int move_and_symlink_path(Tracee *tracee, Reg sysarg, Reg link_target_sysarg)
{
	char original[PATH_MAX];
	char intermediate[PATH_MAX];
	const char *chain;
	const char *name;
	int status;
	int lock;

	/* Note: this path was already canonicalized.  */
	status = read_path(tracee, original, peek_reg(tracee, CURRENT, sysarg));
	if (status < 0)
		return status;

	/* The chain of a file lies next to the first name it had, or in
	 * the l2s directory.  Another PRoot can create it until the lock
	 * is taken, but there too.  Its file may be named directly, c.f.
	 * move_and_symlink_locked_path(), and so may its intermediate, if
	 * it was missing when this path was canonicalized, because another
	 * PRoot was making it again.  */
	name = strrchr(original, '/');
	status = read_faked_hard_link(tracee, original, intermediate);
	if (status == 0)
		chain = intermediate;
	else if (   is_l2s_file(original)
		 || (   status == -ENOENT && name != NULL
		     && strncmp(name + 1, PREFIX, strlen(PREFIX)) == 0))
		chain = original;
	else if (get_l2s_directory()) {
		status = snprintf(intermediate, PATH_MAX, "%s/" PREFIX, l2s_directory);
		if (status < 0 || status >= PATH_MAX)
			return -ENAMETOOLONG;
		chain = intermediate;
	}
	else
		chain = original;

	wait_for_repeated_syscall();
	lock = lock_chains(chain);
	status = move_and_symlink_locked_path(tracee, sysarg, link_target_sysarg);
	unlock_chains(lock);

	return status;
}

/**
 * Decrement the count of the file the @intermediate of the faked hard
 * link @original -- both host paths -- points to, deleting both of them
 * when it was the last link.  This function returns -errno if an error
 * occured, otherwise 0.
 */
static int decrement_intermediate_count(Tracee *tracee, const char original[PATH_MAX],
					const char intermediate[PATH_MAX])
{
	char final[PATH_MAX];
	int status;
	int link_count;

	/* Read intermediate link - if this fails then
	 * this link2symlink is broken and we silently
	 * skip as we were removing it anyway.  */
	if (read_intermediate(tracee, intermediate, final) < 0) {
		VERBOSE(tracee, 1, "Skiping deref of broken link2symlink \"%s\" -> \"%s\"", original, intermediate);
		return 0;
	}

	link_count = get_link_count(final);
	link_count--;

	/* Check if it is or is not the last link to delete */
	if (link_count > 0) {
		/* Nor can a lower count: the one recorded is then too
		 * high, which only keeps the file longer.  */
		status = set_link_count(tracee, intermediate, final, link_count);
		if (status == -EEXIST) {
			VERBOSE(tracee, 1, "link2symlink: a file is in the way, the count of \"%s\" is left as is",
				final);
			return 0;
		}
		if (status < 0)
			return status;
	} else {
		/* If it is the last, delete the intermediate and final */
		status = l2s_unlink(intermediate);
		if (status < 0)
			return -errno;
		status = l2s_unlink(final);
		if (status < 0)
			return -errno;
		status = notify_extensions(tracee, LINK2SYMLINK_UNLINK, (intptr_t) final, 0);
		if (status < 0)
			return status;
		}

	return 0;
}

/**
 * Copy in @chain the path of the intermediate of the chain @path -- a
 * host path -- belongs to: the one a faked hard link points to, or the
 * intermediate @path is, or the one of the final file @path is.  This
 * function returns -errno if @path belongs to no chain, otherwise 0.
 */
static int get_chain(const Tracee *tracee, const char path[PATH_MAX], char chain[PATH_MAX])
{
	size_t length;

	if (read_faked_hard_link(tracee, path, chain) == 0) {
		if (is_intermediate_of(path, chain))
			strcpy(chain, path);
		return 0;
	}

	if (!is_final_file(path))
		return -EINVAL;

	length = strrchr(path, '.') - path;
	memcpy(chain, path, length);
	chain[length] = '\0';

	return 0;
}

/**
 * Decrement the count of the @intermediate of the faked hard link
 * @link, as decrement_intermediate_count() does, now that @link is
 * removed.  The directory of @link was writable to do so, but maybe only
 * for the duration of this syscall -- that's how fake_id0 grants it, c.f.
 * override_permissions() -- and the directory of @intermediate can be
 * another one.  The count is PRoot's own business though, hence the write
 * permission on the latter is granted for the time being when it's
 * lacking.  This function returns -errno if an error occured, otherwise 0.
 */
static int decrement_removed_link_count(Tracee *tracee, const char link[PATH_MAX],
					const char intermediate[PATH_MAX])
{
	char directory[PATH_MAX];
	struct stat statl;
	char *slash;
	int status;

	status = decrement_intermediate_count(tracee, link, intermediate);
	if (status != -EACCES)
		return status;

	strcpy(directory, intermediate);
	slash = strrchr(directory, '/');
	if (slash == NULL || slash == directory)
		return status;
	*slash = '\0';

	if (stat(directory, &statl) < 0
	    || chmod(directory, (statl.st_mode & 07777) | S_IWUSR) < 0)
		return status;

	status = decrement_intermediate_count(tracee, link, intermediate);

	(void) chmod(directory, statl.st_mode & 07777);

	return status;
}

/**
 * Take the locks of the chains the host paths @path1 and @path2 belong
 * to, c.f. lock_chains(): a single one if they lie in the same directory.
 */
static void lock_two_chains(const char path1[PATH_MAX], const char path2[PATH_MAX], int locks[2])
{
	bool is_first;

	locks[1] = -1;
	if (in_same_directory(path1, path2)) {
		locks[0] = lock_chains(path1);
		return;
	}

	/* Two PRoots that take the same locks in another order would wait
	 * for each other.  */
	is_first = strcmp(path1, path2) < 0;
	locks[0] = lock_chains(is_first ? path1 : path2);
	locks[1] = lock_chains(is_first ? path2 : path1);

	/* The missing one may be the one that matters.  */
	if (locks[0] < 0 || locks[1] < 0)
		chains_are_locked = false;
}

/**
 * Perform unlink(2) of the host path @old_path for @tracee -- or, unless
 * @new_path is NULL, renameat2(2) of @old_path to @new_path with @flags --
 * if one of these paths is a faked hard link, and count the name that is
 * removed this way.
 *
 * PRoot has to do it itself, while it holds the lock of the chain.  It used
 * to let the kernel do it, then it decremented the count.  But if two
 * processes replaced the same name at once, both had seen the hard link
 * there, whereas the second one only replaced the file of the first one:
 * the count was decremented twice, and the data deleted along with the
 * last but one name.  Moving a name away needs the lock for the same reason,
 * another process may be about to replace it.
 *
 * This function returns -errno if an error occured, otherwise 0.
 */
static int change_names(Tracee *tracee, const char *old_path, const char *new_path,
			unsigned int flags)
{
	/* Neither of these flags removes the new name: RENAME_NOREPLACE
	 * fails when it exists, RENAME_EXCHANGE gives it to the old file.  */
	const bool removes_name = (flags & (RENAME_NOREPLACE | RENAME_EXCHANGE)) == 0;
	const char *removed_path = (new_path != NULL ? new_path : old_path);
	char locked1[PATH_MAX] = "";
	char locked2[PATH_MAX] = "";
	char chain1[PATH_MAX];
	char chain2[PATH_MAX];
	int locks[2] = { -1, -1 };
	bool is_removed;
	bool is_moved;
	int status;
	int i;

	/* Another PRoot can change these names until the locks are taken,
	 * look at them again then.  */
	for (i = 0; ; i++) {
		is_removed = (read_faked_hard_link(tracee, removed_path, chain1) == 0);
		is_moved = (new_path != NULL && read_faked_hard_link(tracee, old_path, chain2) == 0);
		if (!is_removed && is_moved)
			strcpy(chain1, chain2);
		else if (!is_moved)
			strcpy(chain2, chain1);

		if (   (!is_removed && !is_moved)
		    || (have_same_directory_name(chain1, locked1) && have_same_directory_name(chain2, locked2))
		    || i >= 10)
			break;

		unlock_chains(locks[0]);
		unlock_chains(locks[1]);
		strcpy(locked1, chain1);
		strcpy(locked2, chain2);
		wait_for_repeated_syscall();
		lock_two_chains(chain1, chain2, locks);
	}

	/* Leave it to the kernel.  */
	if (!is_removed && !is_moved) {
		status = 0;
		goto end;
	}

	if (new_path == NULL)
		status = l2s_unlink(old_path);
	else if (flags == 0)
		status = l2s_rename(old_path, new_path);
	else
		status = l2s_renameat2(old_path, new_path, flags);
	if (status < 0) {
		/* What PRoot can't use may still work for the tracee.  */
		status = (flags != 0 && errno == ENOSYS ? 0 : -errno);
		goto end;
	}

	/* On ARM, the exit stage doesn't know the old path of rename(2)
	 * anymore: the result below takes the place of this argument.  */
	if (new_path != NULL && (flags & RENAME_EXCHANGE) == 0)
		(void) notify_extensions(tracee, LINK2SYMLINK_RENAME, (intptr_t) old_path, (intptr_t) new_path);

	if (is_removed && removes_name) {
		status = decrement_removed_link_count(tracee, removed_path, chain1);
		if (status < 0)
			VERBOSE(tracee, 1, "link2symlink: can't decrement the link count of \"%s\", status=%d",
				removed_path, status);
	}

	poke_reg(tracee, SYSARG_RESULT, 0);
	set_sysnum(tracee, PR_void);
	status = 0;

end:
	unlock_chains(locks[0]);
	unlock_chains(locks[1]);

	return status;
}

/**
 * Handle the rename(2) of the path @old_sysarg names to the one
 * @new_sysarg names, with the renameat2(2) @flags.  This function
 * returns -errno if an error occured, otherwise 0.
 */
static int handle_rename(Tracee *tracee, Reg old_sysarg, Reg new_sysarg, unsigned int flags)
{
	char old_path[PATH_MAX];
	char new_path[PATH_MAX];
	char old_chain[PATH_MAX];
	char new_chain[PATH_MAX];
	bool old_internal;
	bool new_internal;
	int status;

	/* Note: these paths were already canonicalized.  */
	status = read_path(tracee, old_path, peek_reg(tracee, CURRENT, old_sysarg));
	if (status < 0)
		return status;

	status = read_path(tracee, new_path, peek_reg(tracee, CURRENT, new_sysarg));
	if (status < 0)
		return status;

	/* The files of a chain have to stay where the names of their
	 * file point to: moving one away, or replacing it, left all
	 * these names dangling.  The tracee reaches them only by their
	 * own names, as they are not listed, c.f. is_internal_file().  */
	old_internal = is_internal_file(old_path, DT_UNKNOWN);
	new_internal = is_internal_file(new_path, DT_UNKNOWN);

	/* Neither of these removes the new name: RENAME_NOREPLACE fails
	 * when it exists, RENAME_EXCHANGE gives it to the old file.  */
	if ((flags & (RENAME_NOREPLACE | RENAME_EXCHANGE)) != 0) {
		if (old_internal || ((flags & RENAME_EXCHANGE) != 0 && new_internal))
			return -EBUSY;
		return change_names(tracee, old_path, new_path, flags);
	}

	if (   get_chain(tracee, new_path, new_chain) < 0
	    || get_chain(tracee, old_path, old_chain) < 0
	    || !is_same_entry(old_chain, new_chain)) {
		if (old_internal || new_internal)
			return -EBUSY;
		return change_names(tracee, old_path, new_path, flags);
	}

	/* Both names are links to the same file -- or are the same
	 * name -- in which case rename(2) does nothing.  The kernel
	 * sees two different symbolic links though, and would replace
	 * the new one with the old one, that is, remove the old name.
	 * The same goes for the files of the chain, which are names of
	 * that file to the tracee, c.f. resolve_faked_hard_link(): the
	 * kernel would have replaced the intermediate with a faked hard
	 * link that points to it, that is, to itself.  Have it rename
	 * the old name onto itself instead: that is the very same no-op,
	 * behind the very same checks (EROFS, ...).  */
	poke_reg(tracee, new_sysarg, peek_reg(tracee, CURRENT, old_sysarg));

	return 0;
}

/**
 * Handle the unlink(2) of the path @sysarg names.  The files of a chain
 * are kept: they are no names of their own, but what all the names of
 * their file go through, c.f. is_internal_file().  Removing one left them
 * all dangling, and the file behind.  The tracee reaches these files only
 * by their own names -- an archive made by an older PRoot may record
 * them, for instance -- and to the tracee they are one more name of
 * their file, c.f. resolve_faked_hard_link(), which isn't counted: its
 * removal leaves the other names as they are.  This function returns
 * -errno if an error occured, otherwise 0.
 */
static int handle_unlink(Tracee *tracee, Reg sysarg)
{
	char path[PATH_MAX];
	int status;

	/* Note: this path was already canonicalized.  */
	status = read_path(tracee, path, peek_reg(tracee, CURRENT, sysarg));
	if (status < 0)
		return status;

	if (!is_internal_file(path, DT_UNKNOWN))
		return change_names(tracee, path, NULL, 0);

	poke_reg(tracee, SYSARG_RESULT, 0);
	set_sysnum(tracee, PR_void);

	return 0;
}

/**
 * Return the d_type of what lstat(2) reports to the tracee for @path --
 * a host path -- if it is a faked hard link, that is, the type of its
 * file, c.f. translated_path().  This function returns -errno if @path
 * is not a faked hard link, or if its file can't be reached.
 */
static int get_faked_hard_link_type(const Tracee *tracee, const char path[PATH_MAX])
{
	char final[PATH_MAX];
	struct stat statl;
	int status;

	status = resolve_faked_hard_link(tracee, path, final);
	if (status < 0)
		return status;

	/* The paths this extension records are absolute; a relative one
	 * would be resolved against the directory of PRoot.  */
	if (final[0] != '/')
		return -EINVAL;

	if (l2s_lstat(final, &statl) < 0)
		return -errno;

	return IFTODT(statl.st_mode);
}

/**
 * Same as get_faked_hard_link_type(), for an entry of a listing the
 * kernel has just made, c.f. is_internal_entry().  This function returns
 * DT_UNKNOWN if this link is gone, or was replaced: nothing tells what it
 * was.
 */
static int get_entry_type(const Tracee *tracee, const char path[PATH_MAX])
{
	char intermediate[PATH_MAX];
	int status;
	int lock;

	/* An ordinary symbolic link gives -EINVAL too.  Only ask once more
	 * if it comes from readlink(2), which may have failed for this
	 * entry or for the target of such a link.  */
	errno = 0;
	status = get_faked_hard_link_type(tracee, path);
	if (   status == -EINVAL && errno == EINVAL
	    && my_readlink(path, intermediate) == -EINVAL)
		return DT_UNKNOWN;
	if (status != -ENOENT && status != DT_LNK)
		return status;

	status = read_faked_hard_link(tracee, path, intermediate);
	if (status < 0)
		return DT_UNKNOWN;

	lock = lock_chains(intermediate);
	status = get_faked_hard_link_type(tracee, path);
	/* It may have been removed before PRoot got the lock.  */
	if (status < 0 && my_readlink(path, intermediate) < 0)
		status = DT_UNKNOWN;
	unlock_chains(lock);

	return status;
}

/**
 * Rewrite the listing the getdents(2) or getdents64(2) @tracee has just
 * performed:
 *
 * - The intermediates and final files of the chains this extension
 *   made are left out, c.f. is_internal_file().  They used to be listed
 *   like any name of their file, so programs that copy a directory --
 *   "cp -a", tar(1) -- made them names of the copy as well, which then
 *   collided with the files of the chains of the copy itself; and
 *   "rm -rf" removed them along with the names of their file, at the
 *   names it had listed them by, while removing those names renamed
 *   them, so a final file was left behind.
 *
 * - The faked hard links get the type lstat(2) reports for them,
 *   instead of DT_LNK, the type of the symbolic links they really are.
 *   Programs that rely on d_type -- "find -type f", ripgrep, Rust's
 *   DirEntry::file_type(), Python's DirEntry.is_symlink() -- otherwise
 *   see a symbolic link where lstat(2) sees a regular file, then skip
 *   it or trip over the contradiction.
 *
 * This syscall is never failed: an entry that can't be checked is left
 * as the kernel reported it.  When every entry it returned is left out,
 * it is made again -- a result of 0 would mean the end of the
 * directory.
 */
static int handle_getdents_exit(Tracee *tracee)
{
	char directory[PATH_MAX];
	char path[PATH_MAX];
	bool directory_known = false;
	bool dirent64;
	size_t reclen_offset;
	size_t name_offset;
	size_t type_offset;
	size_t first_modified;
	size_t offset;
	size_t length;
	size_t kept;
	unsigned short reclen;
	unsigned char type;
	const char *name;
	char *buffer;
	word_t address;
	int status;
	int fd;

	status = (int) peek_reg(tracee, CURRENT, SYSARG_RESULT);
	if (status <= 0)
		return 0;
	length = status;

	/* Another extension -- hidden_files -- already asked for this
	 * syscall to be made again: these entries are going to be
	 * replaced, and they are checked once that is done.  */
	if (has_chained_syscalls(tracee))
		return 0;

	/* The first argument is overwritten by the result on some
	 * architectures, hence ORIGINAL.  */
	fd = (int) peek_reg(tracee, ORIGINAL, SYSARG_1);
	address = peek_reg(tracee, ORIGINAL, SYSARG_2);

	dirent64 = (get_sysnum(tracee, ORIGINAL) == PR_getdents64);
	if (dirent64) {
		/* struct linux_dirent64: 64-bit d_ino and d_off whatever
		 * the ABI, d_reclen, d_type, then d_name.  */
		reclen_offset = 16;
		name_offset = 19;
	}
	else {
		/* struct linux_dirent: d_ino and d_off of a word each,
		 * d_reclen, d_name, then d_type in the last byte of the
		 * record.  */
		reclen_offset = 2 * sizeof_word(tracee);
		name_offset = reclen_offset + 2;
	}

	buffer = talloc_size(tracee->ctx, length);
	if (buffer == NULL)
		return 0;

	status = read_data(tracee, buffer, address, length);
	if (status < 0)
		return 0;

	/* The records kept are moved down over the ones left out: @kept
	 * is where the next one goes, and @first_modified is the first
	 * byte that differs from what the kernel wrote.  */
	first_modified = length;
	kept = 0;

	for (offset = 0; offset + name_offset < length; offset += reclen) {
		bool left_out = false;
		int new_type = -1;

		memcpy(&reclen, buffer + offset + reclen_offset, sizeof(reclen));

		/* Room for an empty name at least, plus d_type at the end
		 * for struct linux_dirent.  */
		if (reclen < name_offset + 2 || reclen > length - offset)
			break;

		type_offset = (dirent64 ? 18 : reclen - 1u);
		type = (unsigned char) buffer[offset + type_offset];

		name = buffer + offset + name_offset;
		if (memchr(name, '\0', reclen - name_offset) == NULL)
			break;

		/* Only names of this extension, and symbolic links: most
		 * entries are neither, and need no syscall at all.  */
		if (type == DT_LNK || strncmp(name, PREFIX, strlen(PREFIX)) == 0) {
			if (!directory_known) {
				status = readlink_proc_pid_fd(tracee->pid, fd, directory);
				if (status < 0 || directory[0] != '/')
					break;
				if (strcmp(directory, "/") == 0)
					directory[0] = '\0';
				directory_known = true;
			}

			status = snprintf(path, PATH_MAX, "%s/%s", directory, name);
			if (status >= 0 && status < PATH_MAX) {
				if (is_internal_entry(path, type))
					left_out = true;
				else if (type == DT_LNK) {
					status = get_entry_type(tracee, path);
					if (status >= 0 && status != DT_LNK)
						new_type = status;
				}
			}
		}

		if (left_out) {
			if (first_modified == length)
				first_modified = kept;
			continue;
		}

		if (kept != offset) {
			memmove(buffer + kept, buffer + offset, reclen);
			if (first_modified == length)
				first_modified = kept;
		}

		if (new_type >= 0) {
			buffer[kept + type_offset] = new_type;
			if (first_modified == length)
				first_modified = kept + type_offset;
		}

		kept += reclen;
	}

	/* Whatever couldn't be parsed is left as is, after the records
	 * that were.  */
	if (offset < length) {
		if (kept != offset)
			memmove(buffer + kept, buffer + offset, length - offset);
		kept += length - offset;
	}

	if (first_modified == length)
		return 0;

	if (kept == 0) {
		status = register_chained_syscall(tracee, get_sysnum(tracee, ORIGINAL),
						peek_reg(tracee, ORIGINAL, SYSARG_1),
						peek_reg(tracee, ORIGINAL, SYSARG_2),
						peek_reg(tracee, ORIGINAL, SYSARG_3),
						0, 0, 0);
		if (status < 0)
			VERBOSE(tracee, 1, "link2symlink: can't list the directory further, status=%d", status);
		return 0;
	}

	/* Only from the first byte that changed -- nothing when only
	 * the last records were left out: without process_vm_writev(2),
	 * this is written word by word.  */
	if (kept > first_modified) {
		status = write_data(tracee, address + first_modified, buffer + first_modified,
				    kept - first_modified);
		if (status < 0)
			return 0;
	}

	if (kept != length)
		poke_reg(tracee, SYSARG_RESULT, kept);

	return 0;
}

/**
 * Give the owner of the directory @path every permission on it, and copy
 * in @mode the one to restore.  The tracee was granted what it needed
 * for the duration of its syscall only, by fake_id0 typically -- c.f.
 * decrement_removed_link_count() -- and what this extension does to
 * the files it made is its own business.  This function returns false
 * if the mode was left as is.
 */
static bool grant_permissions(const char *path, mode_t *mode)
{
	struct stat statd;

	if (stat(path, &statd) < 0 || !S_ISDIR(statd.st_mode))
		return false;

	if ((statd.st_mode & S_IRWXU) == S_IRWXU)
		return false;

	if (chmod(path, (statd.st_mode & 07777) | S_IRWXU) < 0)
		return false;

	*mode = statd.st_mode & 07777;
	return true;
}

/**
 * Remove the directory @path -- a host path -- that the tracee couldn't
 * remove because it isn't empty, if all it contains is the files of
 * chains this extension made, c.f. is_internal_file().  To the tracee
 * this directory is empty: it lists nothing in it.  The files of a
 * chain are kept next to the first name of their file, unless
 * PROOT_L2S_DIR is set, so they remain once that name is gone while
 * others are left in other directories: such a directory couldn't be
 * removed, not even by "rm -rf" of a tree that contains these other
 * names too -- cargo-clean(1) of Rust's hard-linked build outputs, for
 * instance -- as it got there first.  These chains are removed along
 * with it, like "rm -rf" removed them when they were listed: the names
 * left elsewhere are dangling from then on, as they already were then.
 * The l2s directory itself is never emptied this way.  This function
 * returns -ENOTEMPTY if the directory has to be left as is, otherwise
 * the status of rmdir(2).
 */
static int remove_internal_files(Tracee *tracee, const char path[PATH_MAX])
{
	char parent[PATH_MAX];
	char entry_path[PATH_MAX];
	struct dirent *entry;
	struct stat statd;
	struct stat statl;
	char **entries = NULL;
	size_t nb_entries = 0;
	bool granted = false;
	mode_t parent_mode;
	mode_t mode = 0;
	char *slash;
	size_t i;
	DIR *directory;
	int status;

	/* The one PRoot uses, whatever its name is now.  */
	if (   get_l2s_directory()
	    && stat(path, &statd) == 0
	    && (l2s_directory_fd >= 0
		? fstat(l2s_directory_fd, &statl) == 0
		: stat(l2s_directory, &statl) == 0)
	    && statd.st_dev == statl.st_dev
	    && statd.st_ino == statl.st_ino)
		return -ENOTEMPTY;

	directory = opendir(path);
	if (directory == NULL && errno == EACCES) {
		granted = grant_permissions(path, &mode);
		if (granted)
			directory = opendir(path);
	}
	if (directory == NULL) {
		status = -ENOTEMPTY;
		goto end;
	}

	while ((entry = readdir(directory)) != NULL) {
		char **tmp;

		if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
			continue;

		status = snprintf(entry_path, PATH_MAX, "%s/%s", path, entry->d_name);
		if (status < 0 || status >= PATH_MAX || !is_internal_file(entry_path, entry->d_type))
			break;

		tmp = talloc_realloc(tracee->ctx, entries, char *, nb_entries + 1);
		if (tmp == NULL)
			break;
		entries = tmp;

		entries[nb_entries] = talloc_strdup(entries, entry_path);
		if (entries[nb_entries] == NULL)
			break;
		nb_entries++;
	}

	/* Not this extension's business when something else is left --
	 * something hidden from the tracee otherwise, or that appeared in
	 * the meantime.  */
	status = (entry != NULL || nb_entries == 0) ? -ENOTEMPTY : 0;
	closedir(directory);
	if (status < 0)
		goto end;

	for (i = 0; i < nb_entries; i++) {
		status = unlink(entries[i]);
		if (status < 0 && errno == EACCES && !granted) {
			granted = grant_permissions(path, &mode);
			if (granted)
				status = unlink(entries[i]);
		}
		if (status < 0) {
			VERBOSE(tracee, 1, "link2symlink: can't remove \"%s\", errno=%d", entries[i], errno);
			status = -ENOTEMPTY;
			goto end;
		}

		if (is_l2s_file(entries[i]))
			(void) notify_extensions(tracee, LINK2SYMLINK_UNLINK, (intptr_t) entries[i], 0);
	}

	status = (rmdir(path) < 0 ? -errno : 0);
	if (status == -EACCES) {
		strcpy(parent, path);
		slash = strrchr(parent, '/');
		if (slash != NULL && slash != parent) {
			*slash = '\0';
			if (grant_permissions(parent, &parent_mode)) {
				status = (rmdir(path) < 0 ? -errno : 0);
				(void) chmod(parent, parent_mode);
			}
		}
	}

	if (status == 0)
		return 0;
end:
	if (granted)
		(void) chmod(path, mode);

	return status;
}

/**
 * Let the rmdir(2) -- or unlinkat(AT_REMOVEDIR) -- @tracee has just
 * performed on the path its @sysarg names succeed where only files of
 * this extension made the directory not empty, c.f.
 * remove_internal_files().
 */
static void handle_rmdir_exit(Tracee *tracee, Reg sysarg)
{
	char path[PATH_MAX];
	int result;
	int status;

	/* POSIX allows EEXIST too.  */
	result = (int) peek_reg(tracee, CURRENT, SYSARG_RESULT);
	if (result != -ENOTEMPTY && result != -EEXIST)
		return;

	/* Note: this path was already canonicalized.  The first
	 * argument is overwritten by the result on some architectures,
	 * hence MODIFIED.  */
	status = read_path(tracee, path, peek_reg(tracee, MODIFIED, sysarg));
	if (status < 0)
		return;

	status = remove_internal_files(tracee, path);
	if (status == -ENOTEMPTY)
		return;

	poke_reg(tracee, SYSARG_RESULT, (word_t) status);
}

/**
 * Copy in @path the host path of the file the descriptor @fd of
 * @tracee refers to, c.f. readlink_proc_pid_fd().  This function
 * returns -errno if an error occured, or if this file was removed:
 * another one may have got its path since.  Otherwise it returns 0.
 */
static int read_descriptor_path(const Tracee *tracee, int fd, char path[PATH_MAX])
{
	size_t length;
	int status;

	status = readlink_proc_pid_fd(tracee->pid, fd, path);
	if (status < 0) {
		VERBOSE(tracee, 3, "link2symlink: readlink_proc_pid_fd failed, status=%d", status);
		return status;
	}

	length = strlen(path);
	if (   length > strlen(DELETED_SUFFIX)
	    && strcmp(path + length - strlen(DELETED_SUFFIX), DELETED_SUFFIX) == 0)
		return -ENOENT;

	return 0;
}

/**
 * Replace the number of links with @link_count in the structure the
 * kernel filled in for @sysnum, a syscall of the stat(2) family, at
 * @address in the memory of @tracee.  This function returns -errno if
 * an error occured, otherwise 0.
 */
static int fix_link_count(Tracee *tracee, Sysnum sysnum, word_t address, int link_count)
{
	uint32_t nlink = 0;
	size_t size = sizeof(nlink);
	int status;

	if (sizeof(word_t) == sizeof(uint64_t) && get_abi(tracee) != ABI_2) {
		address += offsetof(struct stat, st_nlink);
	}
	/* All the 32-bit ABIs have the same fields up to this one, but
	 * they are shorter in the structure of the first syscalls.  */
	else if (sysnum == PR_stat || sysnum == PR_lstat || sysnum == PR_fstat) {
		address += 10;
		size = sizeof(uint16_t);
	}
	else {
		address += 20;
	}

	/* Only a removed file has no link at all, another one may have
	 * been given its name since then: a descriptor still refers to
	 * the former, whereas @link_count is about the latter.  */
	status = read_data(tracee, &nlink, address, size);
	if (status < 0 || nlink == 0)
		return status;

	/* Note: all supported architectures are little-endian.  */
	nlink = link_count;
	return write_data(tracee, address, &nlink, size);
}

/**
 * sizeof(struct stat) cut to contain only fields that are at same addresses
 * regardless of whenever tracee is 32-bit or 64-bit.
 *
 * This allows modification of following fields:
 * - st_dev
 * - st_mode
 * - st_nlink
 * - st_uid
 * - st_gid
 * - st_rdev
 * - st_size
 * - st_blksize
 * - st_blocks
 */
#define SIZEOF_RELEVANT_STRUCT_STAT 72

/**
 * Make it so fake hard links look like real hard link with respect to number of links and inode
 * This function returns -errno if an error occured, otherwise 0.
 */
static int handle_sysexit_end(Extension *extension)
{
	Tracee *tracee = TRACEE(extension);
	word_t sysnum;

	sysnum = get_sysnum(tracee, ORIGINAL);

	#ifdef USERLAND
		if ((get_sysnum(tracee, CURRENT) == PR_fstat) || (get_sysnum(tracee, CURRENT) == PR_fstat64))
			return 0;

		if (((sysnum == PR_fstat) || (sysnum == PR_fstat64)) && (get_sysnum(tracee, CURRENT) == PR_readlinkat))
			return 0;
	#endif

	switch (sysnum) {

	case PR_fstatat64:                 //int fstatat(int dirfd, const char *pathname, struct stat *buf, int flags);
	case PR_newfstatat:                //int fstatat(int dirfd, const char *pathname, struct stat *buf, int flags);
	case PR_stat64:                    //int stat(const char *path, struct stat *buf);
	case PR_lstat64:                   //int lstat(const char *path, struct stat *buf);
	case PR_fstat64:                   //int fstat(int fd, struct stat *buf);
	case PR_stat:                      //int stat(const char *path, struct stat *buf);
	case PR_lstat:                     //int lstat(const char *path, struct stat *buf);
	case PR_fstat: {                   //int fstat(int fd, struct stat *buf);
		word_t result;
		Reg sysarg_stat;
		Reg sysarg_path;
		int status;
		struct stat statl = {};
		ssize_t size;
		char original[PATH_MAX];
		char intermediate[PATH_MAX];
		char final[PATH_MAX];
		char * name;
		struct stat finalStat;
		int link_count;

		/* Get the address of the 'stat' structure.  */
		if (sysnum == PR_fstatat64 || sysnum == PR_newfstatat)
			sysarg_stat = SYSARG_3;
		else
			sysarg_stat = SYSARG_2;

		/* Override only if it succeed.  */
		result = peek_reg(tracee, CURRENT, SYSARG_RESULT);
		if (result != 0)
			return 0;

		if (sysnum == PR_fstat64 || sysnum == PR_fstat) {
			#ifndef USERLAND
				status = read_descriptor_path(tracee, peek_reg(tracee, MODIFIED, SYSARG_1), original);
				if (status < 0)
					return 0; // Don't alter syscall result
			#endif
			#ifdef USERLAND
				size = read_string(tracee, original, peek_reg(tracee, CURRENT, SYSARG_2), PATH_MAX);
				if (size < 0)
					return size;
				if (size >= PATH_MAX)
					return -ENAMETOOLONG;
			#endif
		} else {
			word_t address;

			if (sysnum == PR_fstatat64 || sysnum == PR_newfstatat)
				sysarg_path = SYSARG_2;
			else
				sysarg_path = SYSARG_1;

			/* Linux 6.11 and later take NULL for an empty path.  */
			address = peek_reg(tracee, MODIFIED, sysarg_path);
			size = (address != 0 ? read_string(tracee, original, address, PATH_MAX) : 1);
			if (size < 0)
				return size;
			if (size >= PATH_MAX)
				return -ENAMETOOLONG;

			/* The path can't be empty without AT_EMPTY_PATH: this
			 * is about the descriptor itself.  Some C libraries
			 * make fstat(3) this way, glibc 2.36 for instance.  */
			if (size <= 1) {
				status = read_descriptor_path(tracee, peek_reg(tracee, MODIFIED, SYSARG_1), original);
				if (status < 0)
					return 0; // Don't alter syscall result
			}
		}

		name = strrchr(original, '/');
		if (name == NULL)
			name = original;
		else
			name++;

		/* Check if it is a link */
		status = lstat(original, &statl);

		if (strncmp(name, PREFIX, strlen(PREFIX)) == 0) {
			if (S_ISLNK(statl.st_mode)) {
				strcpy(intermediate,original);
				goto intermediate_proc;
			} else {
				/* Not every file named like this is one of
				 * this extension: the tracee can make some,
				 * by extracting an archive that contains them
				 * for instance.  Only a final file has an
				 * intermediate that points to it.  */
				if (status < 0 || !is_final_file(original))
					return 0;

				/* The kernel reported this very file, so it
				 * only got its number of links wrong.  The
				 * other fields are left alone: the owner may
				 * have been changed by fake_id0 already.  */
				return fix_link_count(tracee, sysnum, peek_reg(tracee, ORIGINAL, sysarg_stat),
						get_link_count(original));
			}
		}

		if (!S_ISLNK(statl.st_mode))
			return 0;

		/* From here on, a faked hard link that can't be followed
		 * down to its file -- whose backing files were removed
		 * along with the directory of its first name, typically --
		 * is left as the kernel reported it, that is, as the
		 * dangling symbolic link it is.  Failing this syscall made it
		 * impossible to lstat(2), hence to list or to remove with
		 * most tools.  */
		if (read_chain_link(original, intermediate) < 0)
			return 0;

		name = strrchr(intermediate, '/');
		if (name == NULL)
			name = intermediate;
		else
			name++;

		if (strncmp(name, PREFIX, strlen(PREFIX)) != 0 || !belongs_to_guest(tracee, original, intermediate))
			return 0;

		intermediate_proc:
		if (read_intermediate(tracee, intermediate, final) < 0)
			return 0;

		if (lstat(final, &finalStat) < 0)
			return 0;

		link_count = get_link_count(final);
		if (link_count < 0)
			return 0;

		finalStat.st_nlink = link_count;

		#ifdef USERLAND
			/* Overwrite the stat struct with the correct number of "links". */
			read_data(tracee, &statl, peek_reg(tracee, ORIGINAL, sysarg_stat), sizeof(statl));
			finalStat.st_mode = statl.st_mode;
			finalStat.st_uid = statl.st_uid;
			finalStat.st_gid = statl.st_gid;
		#endif
		status = write_data(tracee, peek_reg(tracee, ORIGINAL,  sysarg_stat), &finalStat,
			is_32on64_mode(tracee) ? SIZEOF_RELEVANT_STRUCT_STAT : sizeof(finalStat));
		if (status < 0)
			return status;

		return 0;
	}

	case PR_unlinkat:                  //int unlinkat(int dirfd, const char *pathname, int flags);
		if ((peek_reg(tracee, ORIGINAL, SYSARG_3) & AT_REMOVEDIR) != 0)
			handle_rmdir_exit(tracee, SYSARG_2);
		return 0;

	case PR_rmdir:                     //int rmdir(const char *pathname);
		handle_rmdir_exit(tracee, SYSARG_1);
		return 0;

	case PR_creat:                     //int creat(const char *pathname, mode_t mode);
	case PR_open:                      //int open(const char *pathname, int flags, ...);
	case PR_openat:                    //int openat(int dirfd, const char *pathname, int flags, ...);
	case PR_openat2: {                 //int openat2(int dirfd, const char *pathname, struct open_how *how, size_t size);
		Link2SymlinkConfig *config;
		word_t result;

		/* Nothing to do unless this open was redirected to an l2s
		 * file at the enter stage.  */
		config = get_config(extension, false);
		if (config == NULL || config->pending_link[0] == '\0')
			return 0;

		result = peek_reg(tracee, CURRENT, SYSARG_RESULT);
		if ((int) result >= 0)
			remember_fd(tracee->pid, (int) result, config->pending_link);

		config->pending_link[0] = '\0';

		return 0;
	}

	case PR_getdents:                  //int getdents(unsigned int fd, struct linux_dirent *dirp, unsigned int count);
	case PR_getdents64:                //ssize_t getdents64(int fd, void *dirp, size_t count);
		return handle_getdents_exit(tracee);

	default:
		return 0;
	}
}

static void link2symlink_handle_statx(struct statx_syscall_state *state)
{
	int link_count;

	if (!(state->statx_buf.stx_mask & STATX_NLINK))
		return;

	link_count = get_link_count(state->host_path);
	if (link_count < 0)
		return;

	/* Only a final file has an intermediate that points to it, c.f.
	 * handle_sysexit_end().  */
	if (!is_final_file(state->host_path))
		return;

	state->statx_buf.stx_nlink = link_count;

	/* The statx() that PRoot let the kernel perform did succeed, so
	 * its result was read back from the tracee and is not written
	 * again unless it is explicitly reported as updated.  */
	state->updated_stats = true;
}

/**
 * Tell whether @link -- a host path -- is a faked hard link that leads to
 * no file, not even to one another PRoot is moving right now.  If it was
 * removed or replaced in the meantime, it isn't one anymore.
 */
static bool is_broken_link(const Tracee *tracee, const char link[PATH_MAX])
{
	char intermediate[PATH_MAX];
	char final[PATH_MAX];
	struct stat statl;
	bool found;
	int lock;

	if (read_faked_hard_link(tracee, link, intermediate) < 0)
		return false;

	lock = lock_chains(intermediate);
	found = (   resolve_faked_hard_link(tracee, link, final) == 0
		 && l2s_lstat(final, &statl) == 0);
	unlock_chains(lock);

	return !found && read_faked_hard_link(tracee, link, intermediate) == 0;
}

/**
 * Don't let the open(2)-like syscall @tracee is entering create a file
 * at @host_path, the path it was redirected to from @link: there is one
 * already, and if it gets another name in the meantime, the new one
 * would swallow what @tracee writes.
 */
static void open_existing_file(Tracee *tracee, const char host_path[PATH_MAX],
			const char link[PATH_MAX])
{
	struct stat statl;
	Reg flags_sysarg;
	word_t flags;

	/* When the chain is broken, this makes a new file for all of its
	 * names.  */
	if (l2s_lstat(host_path, &statl) < 0 && is_broken_link(tracee, link))
		return;

	/* The exit stage restores the registers.  */
	switch (get_sysnum(tracee, CURRENT)) {
	case PR_creat:
		set_sysnum(tracee, PR_open);
		poke_reg(tracee, SYSARG_2, O_WRONLY | O_TRUNC);
		return;

	case PR_open:
		flags_sysarg = SYSARG_2;
		break;

	case PR_openat:                    /* This is openat2(2) too.  */
		flags_sysarg = SYSARG_3;
		break;

	default:
		return;
	}

	/* With O_EXCL, the kernel reports that this file exists.  */
	flags = peek_reg(tracee, CURRENT, flags_sysarg);
	if ((flags & O_CREAT) != 0 && (flags & O_EXCL) == 0)
		poke_reg(tracee, flags_sysarg, flags & ~(word_t) O_CREAT);
}

/**
 * Remember the name the tracee of @extension used for the file its
 * syscall is about, when @host_path -- the path this syscall was
 * redirected to -- is a file of the l2s directory.  It is needed at the
 * exit stage:
 *
 * - The kernel knows nothing about faked hard links, so it would report
 *   @host_path in "/proc/<PID>/fd/<FD>" once this file is opened, c.f.
 *   readlink_proc_fd().
 *
 * - This file gets another name when its link count changes, which may
 *   happen before the kernel looks for it, c.f. repeat_missed_syscall().
 */
static void remember_redirected_link(Extension *extension, const char host_path[PATH_MAX])
{
	Tracee *tracee = TRACEE(extension);
	Sysnum sysnum = get_sysnum(tracee, ORIGINAL);
	Link2SymlinkConfig *config;

	/* PRoot translates paths for itself at the exit stage.  */
	if (!IS_IN_SYSENTER(tracee) || !is_l2s_file(host_path))
		return;

	/* The tracee may have named the l2s file directly.  Otherwise,
	 * don't check that the link still leads there: another process can
	 * remove it at any time.  */
	config = get_config(extension, false);
	if (config == NULL || config->dereferenced_link[0] == '\0')
		return;

	strcpy(config->pending_link, config->dereferenced_link);

	if (is_open_syscall(sysnum))
		open_existing_file(tracee, host_path, config->pending_link);

	/* Seccomp lets PRoot skip the exit stage by default, but not the
	 * one of these syscalls.  Don't ask for it, PRoot can often handle
	 * it right away then, c.f. finish_syscall_at_enter().  */
	if (is_stat_syscall(sysnum))
		return;

	tracee->sysexit_pending = true;
	tracee->restart_how = PTRACE_SYSCALL;
}

/**
 * Remember @host_path, the ordinary file the syscall of the tracee of
 * @extension is about, as long as another process may replace it with a
 * faked hard link before the kernel looks for it.  The kernel follows this
 * symbolic link then, and misses its file if the link count changes at
 * this very moment, c.f. repeat_missed_syscall().
 *
 * With O_CREAT, it even made a new file at the former place of the file.
 * So don't let it create a file that exists already, nor open one that
 * didn't exist until now: O_EXCL doesn't follow symbolic links.  The tracee
 * can't see that with fcntl(F_GETFL), unlike O_NOFOLLOW.
 */
static void remember_ordinary_file(Extension *extension, const char host_path[PATH_MAX])
{
	Tracee *tracee = TRACEE(extension);
	Link2SymlinkConfig *config;
	Reg flags_sysarg = SYSARG_2;
	word_t flags = 0;
	struct stat statl;
	bool creates;
	int error = 0;

	/* PRoot translates paths for itself at the exit stage.  */
	if (!IS_IN_SYSENTER(tracee))
		return;

	switch (get_sysnum(tracee, CURRENT)) {
	case PR_creat:
		flags = O_CREAT | O_WRONLY | O_TRUNC;
		break;

	case PR_open:
		flags = peek_reg(tracee, CURRENT, flags_sysarg);
		break;

	case PR_openat:                    /* This is openat2(2) too.  */
		flags_sysarg = SYSARG_3;
		flags = peek_reg(tracee, CURRENT, flags_sysarg);
		break;

	default:
		break;
	}
	creates = ((flags & O_CREAT) != 0 && (flags & (O_EXCL | O_PATH | O_DIRECTORY)) == 0);

	/* The exit stage takes time, most syscalls don't need it.  */
	if (!creates && (last_change == 0 || get_seconds() - last_change > 1))
		return;

	config = get_config(extension, true);
	if (config == NULL || config->nb_repetitions >= 100)
		return;

	if (creates) {
		if (l2s_lstat(host_path, &statl) == 0) {
			/* The kernel only refuses to open a directory
			 * because of O_CREAT.  */
			if (S_ISDIR(statl.st_mode) || S_ISLNK(statl.st_mode))
				return;
			flags &= ~(word_t) O_CREAT;
			error = -ENOENT;
		}
		else if (errno == ENOENT) {
			flags |= O_EXCL;
			error = -EEXIST;
		}
		else
			return;

		/* The exit stage restores the registers.  */
		if (get_sysnum(tracee, CURRENT) == PR_creat) {
			poke_reg(tracee, SYSARG_3, peek_reg(tracee, CURRENT, SYSARG_2));
			set_sysnum(tracee, PR_open);
		}
		poke_reg(tracee, flags_sysarg, flags);
	}

	strcpy(config->pending_file, host_path);
	config->pending_error = error;

	/* C.f. remember_redirected_link().  */
	if (is_stat_syscall(get_sysnum(tracee, ORIGINAL)))
		return;

	tracee->sysexit_pending = true;
	tracee->restart_how = PTRACE_SYSCALL;
}

/**
 * Have the tracee of @extension make its syscall again if the kernel
 * didn't find the file this syscall was redirected to although it
 * exists: it got another name in the meantime, because its link count
 * has changed.  Do the same if the tracee named a faked hard link that
 * was removed or replaced with another file: the latter is the one to
 * use then, or a new one has to be created, c.f. open_existing_file().
 * And do it if an ordinary file was replaced with a faked hard link, or
 * appeared, before the kernel looked for it, c.f. remember_ordinary_file().
 */
static void repeat_missed_syscall(Extension *extension)
{
	Tracee *tracee = TRACEE(extension);
	Link2SymlinkConfig *config;
	struct stat statl;
	int result;

	config = get_config(extension, false);
	if (config == NULL || config->nb_repetitions >= 100)
		return;

	/* The error may be about something else, so don't do it forever.  */
	result = (int) peek_reg(tracee, CURRENT, SYSARG_RESULT);
	if (config->pending_link[0] != '\0') {
		if (result != -ENOENT || is_broken_link(tracee, config->pending_link))
			return;
	}
	else if (config->pending_file[0] == '\0')
		return;
	else if (config->pending_error != 0) {
		if (result != config->pending_error)
			return;
	}
	else {
		/* Most often, there is no such file.  */
		if (   result != -ENOENT
		    || l2s_lstat(config->pending_file, &statl) < 0
		    || is_broken_link(tracee, config->pending_file))
			return;
	}

	config->is_repeated = true;
	tracee->repeat_syscall = true;
	last_change = get_seconds();
}

/**
 * What the canonicalization of the guest path being translated found
 * out about its final host path: whether it is a symlink, according to
 * the lstat(2) made for its HOST_PATH event.  This spares translated_path()
 * a readlink(2) that can't succeed, it's made for nearly every path.
 * Not attached to a tracee: a translation is done at once, from its
 * GUEST_PATH event to its TRANSLATED_PATH event.
 */
static struct {
	/* Whether a translation is in progress, see the GUEST_PATH and
	 * TRANSLATED_PATH events.  */
	bool translating;

	/* Whether the fields below describe the final host path of the
	 * translation in progress.  */
	bool known;

	bool is_symlink;
	char path[PATH_MAX];
} final_host_path;

/**
 * Remember what lstat(2) reported for @host_path, the final component
 * of the translation in progress, as @access tells.  The last one
 * reported is the one the translation ends with: the target of the
 * symlinks it follows comes after them.
 */
static void remember_final_host_path(const char *host_path, const HostPathAccess *access)
{
	size_t length;

	if (!final_host_path.translating || !access->is_final)
		return;

	length = strlen(host_path);
	if (length >= sizeof(final_host_path.path)) {
		final_host_path.known = false;
		return;
	}

	memcpy(final_host_path.path, host_path, length + 1);

	/* When lstat(2) failed, readlink(2) would fail the same way:
	 * there's no such file, or it can't be reached.  */
	final_host_path.is_symlink = (access->lstat != NULL && S_ISLNK(access->lstat->st_mode));
	final_host_path.known = true;
}

/**
 * Tell whether @translated_path, the result of the translation that is
 * ending, may be a symlink, then forget about this translation.  It is
 * known not to be one when the canonicalization made lstat(2) on this
 * very path and it didn't report a symlink -- the paths that end with
 * "/" or "/." for instance aren't the ones it lstat()ed.
 */
static bool translated_path_may_be_symlink(const char translated_path[PATH_MAX])
{
	bool may_be_symlink = (   !final_host_path.known
			       || final_host_path.is_symlink
			       || strcmp(final_host_path.path, translated_path) != 0);

	final_host_path.translating = false;
	final_host_path.known = false;

	return may_be_symlink;
}

/**
 * When @translated_path is a faked hard-link, replace it with the
 * point it (internally) points to.
 */
static void translated_path(Extension *extension, char translated_path[PATH_MAX])
{
	Tracee *tracee = TRACEE(extension);
	Link2SymlinkConfig *config;
	char final[PATH_MAX];
	bool may_be_symlink;

	may_be_symlink = translated_path_may_be_symlink(translated_path);

	/* Don't translate l2s symlinks if call is (un)link */
	Sysnum sysnum = get_sysnum(tracee, ORIGINAL);
	if (   sysnum == PR_unlink
	    || sysnum == PR_unlinkat
	    || sysnum == PR_link
	    || sysnum == PR_linkat
	    || sysnum == PR_rename
	    || sysnum == PR_renameat
	    || sysnum == PR_renameat2) {
		return;
	}

	if (should_skip_file_access_due_to_f2fs_bug(tracee, translated_path))
		return;

	/* The canonicalization dereferenced the faked hard links this
	 * path was made of, except its last component when it was asked
	 * not to -- lstat(2), open(O_NOFOLLOW), ... -- in which case
	 * that is done here.  The name of that link is remembered the
	 * same way, a faked hard link is a regular file to the tracee.  */
	if (may_be_symlink && resolve_faked_hard_link(tracee, translated_path, final) == 0) {
		config = get_config(extension, true);
		if (config != NULL)
			strcpy(config->dereferenced_link, translated_path);

		strcpy(translated_path, final);
	}

	/* The program is opened by PRoot, then by its loader.  */
	if (sysnum == PR_execve || sysnum == PR_execveat)
		return;

	if (is_l2s_file(translated_path))
		remember_redirected_link(extension, translated_path);
	else if (!may_be_symlink)
		remember_ordinary_file(extension, translated_path);
}

/**
 * Give the name @path -- a host path -- to a copy of the regular file
 * @source_fd, which @stats describes.  Like linkat(2), this fails with
 * -EEXIST if there is something at this path already.  The copy is made
 * under a temporary name in the same directory: if PRoot is killed
 * meanwhile, an incomplete file doesn't stay at @path, where it would
 * make the next try fail.  This function returns -errno if an error
 * occured, otherwise 0.
 */
static int copy_to_new_name(int source_fd, const struct stat *stats, const char path[PATH_MAX])
{
	char temporary[PATH_MAX];
	char buffer[64 * 1024];
	struct stat existing;
	const char *slash;
	ssize_t written;
	ssize_t size;
	ssize_t done;
	int status;
	int fd;
	int i;

	slash = strrchr(path, '/');
	if (slash == NULL)
		return -EINVAL;

	/* Don't copy the file for nothing, open(2) checks this for good
	 * below.  */
	if (lstat(path, &existing) == 0)
		return -EEXIST;

	for (i = 0; ; i++) {
		if (i >= 100)
			return -EAGAIN;

		/* Note: this can't be mistaken for the final name of a
		 * faked hard link, c.f. get_link_count().  */
		status = snprintf(temporary, PATH_MAX, "%.*s/%scopy.%d.%d",
				(int) (slash - path), path, PREFIX, (int) getpid(), i);
		if (status < 0 || status >= PATH_MAX)
			return -ENAMETOOLONG;

		fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
		if (fd >= 0)
			break;
		if (errno != EEXIST)
			return -errno;
	}

	while ((size = read(source_fd, buffer, sizeof(buffer))) > 0) {
		for (done = 0; done < size; done += written) {
			written = write(fd, buffer + done, size - done);
			if (written <= 0) {
				status = written < 0 ? -errno : -EIO;
				goto error;
			}
		}
	}
	if (size < 0) {
		status = -errno;
		goto error;
	}

	/* The set-user-ID and set-group-ID bits have to be set last, as
	 * writing clears them.  An error is ignored: not all filesystems
	 * store a mode.  */
	(void) fchmod(fd, stats->st_mode & 07777);

	/* Some filesystems report write errors only now.  */
	status = close(fd);
	fd = -1;
	if (status < 0) {
		status = -errno;
		goto error;
	}

	/* rename(2) replaces what is at the new name, and renameat2(2) can't
	 * be used on Android, c.f. rename_noreplace() in syscall/socket.c.
	 * So take the name first, with an empty file: only this one is
	 * replaced.  */
	fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0) {
		status = -errno;
		goto error;
	}

	if (rename(temporary, path) < 0) {
		status = -errno;
		(void) unlink(path);
		goto error;
	}

	close(fd);
	return 0;

error:
	if (fd >= 0)
		close(fd);
	(void) unlink(temporary);
	return status;
}

/**
 * Replace @host_path with its intermediate if it is a file this extension
 * has moved into the l2s directory: this one gets another name each time
 * its link count changes, whereas the intermediate always leads to it.
 */
static void binding_host_path(const Tracee *tracee, char host_path[PATH_MAX])
{
	char intermediate[PATH_MAX];

	if (is_l2s_file(host_path) && find_intermediate(tracee, host_path, intermediate) == 0)
		strcpy(host_path, intermediate);
}

/**
 * Handler for linkat(..., "/proc/X/fd/Y", ..., AT_SYMLINK_FOLLOW)
 *
 * Returns:
 *    1 if operation was handled successfully
 *      (Syscall should be marked as successful without further actions)
 *    0 if this wasn't linkat from /proc//fd
 *      (Caller should proceed with usual link2symlink)
 *   <0 if operation failed
 *      (Syscall should be marked as failed without further actions)
 */
static int handle_linkat_from_proc_fd(Tracee *tracee) {
	/* Read source path, return if it is empty or doesn't belong to /proc  */
	char proc_path[128];
	ssize_t size = read_string(tracee, proc_path, peek_reg(tracee, CURRENT, SYSARG_2), sizeof(proc_path));
	if (size <= 1 || size >= (ssize_t) sizeof(proc_path)) {
		return 0;
	}
	if (compare_paths(proc_path, "/proc") != PATH2_IS_PREFIX) {
		return 0;
	}

	/* Ensure provided path is symlink to " (deleted)" file  */
	char target_path[PATH_MAX] = {};
	int status = readlink(proc_path, target_path, sizeof(target_path));
	if (status < 10 || status >= (ssize_t) sizeof(target_path)) {
		return 0;
	}
	if (0 != memcmp(&target_path[status - 10], DELETED_SUFFIX, 10)) {
		return 0;
	}

	/* Read stats of source file, ensure it is regular file  */
	struct stat stats = {};
	if (0 != stat(proc_path, &stats)) {
		return 0;
	}
	if (!S_ISREG(stats.st_mode)) {
		return 0;
	}

	/* Read path of target file (already translated by proot)  */
	size = read_string(tracee, target_path, peek_reg(tracee, CURRENT, SYSARG_4), PATH_MAX);
	if (size < 0 || size >= (ssize_t) sizeof(target_path)) {
		return 0;
	}

	/* Open source file for reading.  linkat(2) doesn't need the
	 * permission to read it, so allow this for a moment if necessary  */
	int source_fd = open(proc_path, O_RDONLY);
	if (source_fd < 0 && errno == EACCES
	    && chmod(proc_path, (stats.st_mode & 07777) | S_IRUSR) == 0) {
		source_fd = open(proc_path, O_RDONLY);
		(void) chmod(proc_path, stats.st_mode & 07777);
	}

	/* Point of no return, from here on any errors are propagated to
	 * caller: with "return 0" the usual link2symlink would make a
	 * symbolic link to a path that doesn't exist, and report a success  */
	if (source_fd < 0)
		return -errno;

	status = copy_to_new_name(source_fd, &stats, target_path);
	close(source_fd);
	if (status < 0)
		return status;

	/* Copy successful, nothing more to be done for this syscall  */
	return 1;
}

/**
 * Handler for this @extension.  It is triggered each time an @event
 * occurred.  See ExtensionEvent for the meaning of @data1 and @data2.
 */
int link2symlink_callback(Extension *extension, ExtensionEvent event,
			intptr_t data1, intptr_t data2 UNUSED)
{
	int status;

	switch (event) {
	case INITIALIZATION: {
		/* List of syscalls handled by this extensions.  */
		static FilteredSysnum filtered_sysnums[] = {
			{ PR_link,		FILTER_SYSEXIT },
			{ PR_linkat,		FILTER_SYSEXIT },
			{ PR_unlink,		FILTER_SYSEXIT },
			{ PR_unlinkat,		FILTER_SYSEXIT },
			{ PR_fstat,		FILTER_SYSEXIT },
			{ PR_fstat64,		FILTER_SYSEXIT },
			{ PR_fstatat64,		FILTER_SYSEXIT },
			{ PR_lstat,		FILTER_SYSEXIT },
			{ PR_lstat64,		FILTER_SYSEXIT },
			{ PR_newfstatat,	FILTER_SYSEXIT },
			{ PR_stat,		FILTER_SYSEXIT },
			{ PR_stat64,		FILTER_SYSEXIT },
			{ PR_rename,		FILTER_SYSEXIT },
			{ PR_renameat,		FILTER_SYSEXIT },
			{ PR_renameat2,		FILTER_SYSEXIT },
			{ PR_getdents,		FILTER_SYSEXIT },
			{ PR_getdents64,	FILTER_SYSEXIT },
			{ PR_rmdir,		FILTER_SYSEXIT },
			FILTERED_SYSNUM_END,
		};
		extension->filtered_sysnums = filtered_sysnums;

		/* Before the first tracee can change it.  */
		(void) get_l2s_directory();
		return 0;
	}

	case SYSCALL_ENTER_START: {
		/* Forget any dereference that was not consumed by the exit
		 * stage of the syscall it was made for.  */
		Link2SymlinkConfig *config = get_config(extension, false);
		if (config != NULL) {
			config->pending_link[0] = '\0';
			config->pending_file[0] = '\0';
			config->nb_repetitions = config->is_repeated ? config->nb_repetitions + 1 : 0;
			if (config->is_repeated)
				is_repeating = true;
			config->is_repeated = false;
		}

		return 0;
	}

	case SYSCALL_ENTER_ACCEPTED: {
		Tracee *tracee = TRACEE(extension);

		/* PRoot has already answered it.  */
		if (is_voided_syscall(tracee, CURRENT))
			return 0;

		switch (get_sysnum(tracee, ORIGINAL)) {
		case PR_rename:
			/*int rename(const char *oldpath, const char *newpath);
			 *If newpath is a psuedo hard link decrement the link count
			 *too, c.f. change_names().
			 */

			return handle_rename(tracee, SYSARG_1, SYSARG_2, 0);

		case PR_renameat:
		case PR_renameat2:
			/*int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath);
			 *int renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags);
			 *If newpath is a psuedo hard link decrement the link count
			 *too, c.f. change_names().
			 */

			return handle_rename(tracee, SYSARG_2, SYSARG_4,
					get_sysnum(tracee, ORIGINAL) == PR_renameat2
					? peek_reg(tracee, CURRENT, SYSARG_5) : 0);

		case PR_unlink:
			/* If path points a file that is an symlink to a file that begins
			 *   with PREFIX, let the file be deleted, but also decrement the
			 *   hard link count, if it is greater than 1, otherwise delete
			 *   the original file and intermediate file too, c.f.
			 *   change_names().
			 */

			return handle_unlink(tracee, SYSARG_1);

		case PR_unlinkat:
			/* If this is request to delete directory, don't handle it here.
			 * directories cannot be hard links.  The kernel refuses
			 * any other flag.  */
			if ((unsigned int) peek_reg(tracee, CURRENT, SYSARG_3) != 0)
				return 0;

			/* If path points a file that is a symlink to a file that begins
			 *   with PREFIX, let the file be deleted, but also delete the
			 *   symlink that was created and decremnt the count that is tacked
			 *   to end of original file, c.f. change_names().
			 */

			return handle_unlink(tracee, SYSARG_2);

		case PR_link:
			/* Convert:
			 *
			 *     int link(const char *oldpath, const char *newpath);
			 *
			 * into:
			 *
			 *     int symlink(const char *oldpath, const char *newpath);
			 */

			status = move_and_symlink_path(tracee, SYSARG_1, SYSARG_2);
			if (status < 0)
				return status;

			break;

		case PR_linkat:
			/*
			 * Handle linkat(..., "/proc/X/fd/Y", ..., AT_SYMLINK_FOLLOW)
			 */
			if (peek_reg(tracee, CURRENT, SYSARG_5) & AT_SYMLINK_FOLLOW) {
				status = handle_linkat_from_proc_fd(tracee);
				if (status < 0)
					return status;
				if (status == 1) {
					set_sysnum(tracee, PR_void);
					poke_reg(tracee, SYSARG_RESULT, 0);
					return 0;
				}
			}

			/* Convert:
			 *
			 *     int linkat(int olddirfd, const char *oldpath,
			 *                int newdirfd, const char *newpath, int flags);
			 *
			 * into:
			 *
			 *     int symlink(const char *oldpath, const char *newpath);
			 *
			 * Note: PRoot has already canonicalized
			 * linkat() paths this way:
			 *
			 *   olddirfd + oldpath -> oldpath
			 *   newdirfd + newpath -> newpath
			 */

			status = move_and_symlink_path(tracee, SYSARG_2, SYSARG_4);
			if (status < 0)
				return status;

			break;

		default:
			break;
		}
		return 0;
	}

	case SYSCALL_EXIT_END: {
		repeat_missed_syscall(extension);
		return handle_sysexit_end(extension);
	}

	case SYSCALL_CHAINED_EXIT: {
		Tracee *tracee = TRACEE(extension);
		word_t sysnum = get_sysnum(tracee, ORIGINAL);
		word_t chained_sysnum = get_sysnum(tracee, CURRENT);

		/* hidden_files reissues getdents(2), with the same
		 * arguments, when it hid every entry it returned.  */
		if ((sysnum == PR_getdents || sysnum == PR_getdents64) && chained_sysnum == sysnum)
			return handle_getdents_exit(tracee);

#ifdef USERLAND
		/* fake_id0 emulates fstat(2) with a readlinkat(2) of
		 * /proc/<pid>/fd/<fd> and a chained fstatat(2) of its
		 * target.  */
		if ((sysnum == PR_fstat || sysnum == PR_fstat64)
		    && (chained_sysnum == PR_fstatat64 || chained_sysnum == PR_newfstatat))
			return handle_sysexit_end(extension);
#endif
		return 0;
	}

	case GUEST_PATH: {
		/* A new path is about to be canonicalized.  */
		Link2SymlinkConfig *config = get_config(extension, false);
		if (config != NULL)
			config->dereferenced_link[0] = '\0';

		final_host_path.translating = true;
		final_host_path.known = false;
		return 0;
	}

	case HOST_PATH:
		remember_final_host_path((const char *) data1, (const HostPathAccess *) data2);
		return 0;

	case SYMLINK_DEREFERENCED:
		repair_chain_link((const char *) data1, (char *) data2);
		remember_dereferenced_link(extension, (const char *) data1, (const char *) data2);
		return 0;

	case TRANSLATED_PATH:
		translated_path(extension, (char *) data1);
		return 0;

	case STATX_SYSCALL:
		link2symlink_handle_statx((struct statx_syscall_state *) data1);
		return 0;

	case READLINK_PROC_FD:
		readlink_proc_fd(TRACEE(extension), (struct readlink_proc_fd_state *) data1);
		return 0;

	case EXECVE_PROC_EXE:
		execve_proc_exe(extension, (struct execve_proc_exe_state *) data1);
		return 0;

	case BINDING_HOST_PATH:
		binding_host_path(TRACEE(extension), (char *) data1);
		return 0;

	case INHERIT_PARENT:
		/* The configuration only describes the syscall being
		 * processed, hence it can't be shared with the child.  */
		return 1;

	case INHERIT_CHILD:
		/* Nothing to inherit: the child's configuration is
		 * allocated when it is needed.  */
		return 0;

	default:
		return 0;
	}
}
