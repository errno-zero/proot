#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

/* replace_at_once ROUNDS PROCESS BARRIER: run in the same directory by two
 * processes at once, PROCESS is 0 and 1.  In each round, both change the
 * same name of a hard-linked file, then the first one checks that the link
 * count is right.  */

static volatile int *steps;
static int self;

/* Wait until the other process is there too.  */
static void meet(void)
{
	int step = ++steps[self];

	__sync_synchronize();
	while (steps[1 - self] < step)
		sched_yield();
}

static void create(const char *name)
{
	int fd = open(name, O_WRONLY | O_CREAT | O_TRUNC, 0600);

	if (fd < 0 || write(fd, name, strlen(name)) < 0) {
		perror(name);
		exit(EXIT_FAILURE);
	}
	close(fd);
}

static int rename_with_flags(const char *old, const char *new, int flags)
{
#ifdef SYS_renameat2
	return syscall(SYS_renameat2, AT_FDCWD, old, AT_FDCWD, new, flags);
#else
	errno = ENOSYS;
	return -1;
#endif
}

/* Remove each file, and return whether as many of them had the content of
 * "kept" as this file had links.  */
static int check(int round)
{
	struct dirent *entry;
	struct stat stats;
	char content[16];
	DIR *directory;
	int nb_names = 0;
	int fd;

	memset(&stats, 0, sizeof(stats));
	if (stat("kept", &stats) < 0)
		perror("kept");

	directory = opendir(".");
	while (directory != NULL && (entry = readdir(directory)) != NULL) {
		if (entry->d_name[0] == '.')
			continue;

		memset(content, 0, sizeof(content));
		fd = open(entry->d_name, O_RDONLY);
		if (fd < 0 || read(fd, content, sizeof(content) - 1) < 0)
			perror(entry->d_name);
		close(fd);

		nb_names += (strcmp(content, "kept") == 0);
	}
	closedir(directory);

	unlink("kept");
	unlink("name");
	unlink("new");
	unlink("other");
	unlink("moved");

	if (nb_names > 0 && nb_names == (int) stats.st_nlink)
		return 1;

	printf("case %d: %d names, %d links\n", round % 5, nb_names, (int) stats.st_nlink);
	return 0;
}

int main(int argc, char **argv)
{
	int nb_failures = 0;
	int round;
	int fd;

	if (argc < 4)
		return EXIT_FAILURE;
	self = atoi(argv[2]);

	/* The other process may be gone.  */
	alarm(60);

	fd = open(argv[3], O_RDWR | O_CREAT, 0600);
	if (fd < 0 || ftruncate(fd, 4096) < 0)
		return EXIT_FAILURE;
	steps = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (steps == MAP_FAILED)
		return EXIT_FAILURE;

	for (round = 0; round < atoi(argv[1]); round++) {
		if (self == 0) {
			create("kept");
			create("new");
			create("other");
			if (link("kept", "name") < 0)
				perror("link");
		}

		/* What fails here came too late.  */
		meet();
		if (self == 0)
			(void) rename("new", "name");
		else switch (round % 5) {
		case 0: (void) rename("other", "name"); break;
		case 1: (void) unlink("name"); break;
		case 2: (void) rename("name", "moved"); break;
		case 3: (void) rename_with_flags("name", "moved", 1 /* RENAME_NOREPLACE */); break;
		case 4: (void) rename_with_flags("name", "other", 2 /* RENAME_EXCHANGE */); break;
		}
		meet();

		if (self == 0 && !check(round))
			nb_failures++;
		meet();
	}

	return nb_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
