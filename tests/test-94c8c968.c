/* With -0, PRoot relaxes the permissions of a read-only directory while a
 * process creates a file in it, then restores them.  When another process
 * changed the mode of this directory in the meantime, its former mode was
 * restored: chmod(2) had reported a success, but nothing had changed.  And
 * when a chmod(2) had failed, its mode was "restored" nevertheless.  */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_fchmodat2
#define SYS_fchmodat2 452
#endif

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif

#define NB_WRITERS 3
#define NB_ROUNDS 48

static char directory[4096];
#define PATH_SIZE (sizeof(directory) + 16)

/* Shared with the writers.  */
static struct {
	volatile bool is_writing[NB_WRITERS];
	volatile bool stop;
} *shared;

static void get_path(char path[PATH_SIZE], int writer)
{
	snprintf(path, PATH_SIZE, "%s/%d", directory, writer);
}

static void write_files(int writer)
{
	char path[PATH_SIZE];
	int fd;

	get_path(path, writer);
	while (!shared->stop) {
		/* This is about the mode: open(2) may fail, if chmod(2)
		 * is executed right between its two stages.  */
		fd = open(path, O_WRONLY | O_CREAT, 0600);
		if (fd >= 0)
			close(fd);
		unlink(path);
		shared->is_writing[writer] = true;
	}
	_exit(EXIT_SUCCESS);
}

static int change_mode(int round, int fd, mode_t mode)
{
	int status;

	switch (round % 3) {
	case 0:
		return chmod(directory, mode);

	case 1:
		status = syscall(SYS_fchmodat2, fd, "", mode, AT_EMPTY_PATH);
		if (status == 0 || errno != ENOSYS)
			return status;
		/* Fall through.  */
	default:
		return fchmod(fd, mode);
	}
}

int main(void)
{
	/* The third one lets them write without the help of PRoot, the last
	 * one takes this permission away.  */
	static const mode_t modes[] = { 0511, 0555, 0755, 0555 };
	const char *tmp = getenv("TMPDIR");
	char path[PATH_SIZE];
	int nb_lost = 0;
	int round;
	int fd;
	int i;

	shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
		MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (shared == MAP_FAILED)
		exit(EXIT_FAILURE);

	snprintf(directory, sizeof(directory), "%s/test-94c8c968.XXXXXX", tmp ? tmp : "/tmp");
	if (mkdtemp(directory) == NULL)
		exit(EXIT_FAILURE);

	fd = open(directory, O_RDONLY | O_DIRECTORY);
	if (fd < 0 || fchmod(fd, 0555) < 0)
		exit(EXIT_FAILURE);

	for (round = 0; round < NB_ROUNDS; round++) {
		const mode_t mode = modes[round % 4];
		struct stat statl;
		int status;

		shared->stop = false;
		for (i = 0; i < NB_WRITERS; i++) {
			shared->is_writing[i] = false;
			switch (fork()) {
			case -1:
				shared->stop = true;
				exit(EXIT_FAILURE);
			case 0:
				write_files(i);
			}
		}

		for (i = 0; i < NB_WRITERS; i++) {
			while (!shared->is_writing[i])
				usleep(100);
		}

		status = change_mode(round, fd, mode);
		if (status < 0)
			perror("chmod");

		/* Nothing may be left of a chmod(2) that failed, because of
		 * a wrong flag here.  */
		if (round % 8 < 4 && syscall(SYS_fchmodat2, AT_FDCWD, directory, 0700, 0x40000000) == 0) {
			fprintf(stderr, "fchmodat2: unexpected success\n");
			status = -1;
		}

		/* The mode is relaxed as long as they write.  */
		shared->stop = true;
		while (wait(NULL) > 0)
			;

		if (status < 0 || fstat(fd, &statl) < 0 || (statl.st_mode & 07777) != mode)
			nb_lost++;
	}

	/* unlink(2) may have failed too, for the same reason as open(2).  */
	if (fchmod(fd, 0755) < 0)
		perror("fchmod");
	for (i = 0; i < NB_WRITERS; i++) {
		get_path(path, i);
		unlink(path);
	}
	if (rmdir(directory) < 0)
		perror("rmdir");

	if (nb_lost != 0) {
		fprintf(stderr, "%d of %d modes were lost\n", nb_lost, NB_ROUNDS);
		exit(EXIT_FAILURE);
	}

	exit(EXIT_SUCCESS);
}
