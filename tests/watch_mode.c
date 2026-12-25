/* watch_mode FILE NAME: rename, link and unlink FILE -- which has to be
 * read-only -- through NAME in a loop, and exit with 1 if another process
 * sees it with a different mode in the meantime.  */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define COUNT 2000

int main(int argc, char **argv)
{
	struct stat expected;
	struct stat stats;
	int status = 0;
	int wrong = 0;
	pid_t pid;
	int fd;
	int i;

	if (argc != 3)
		return EXIT_FAILURE;

	fd = open(argv[1], O_RDONLY);
	if (fd < 0 || fstat(fd, &expected) < 0)
		return EXIT_FAILURE;

	pid = fork();
	if (pid < 0)
		return EXIT_FAILURE;

	if (pid == 0) {
		for (i = 0; i < COUNT; i++) {
			if (rename(argv[1], argv[2]) < 0 || rename(argv[2], argv[1]) < 0)
				_exit(EXIT_FAILURE);
			/* Not every file-system has hard links.  */
			if (link(argv[1], argv[2]) == 0 && unlink(argv[2]) < 0)
				_exit(EXIT_FAILURE);
		}
		_exit(EXIT_SUCCESS);
	}

	/* The descriptor leads to the file, whatever its name is.  */
	while (waitpid(pid, &status, WNOHANG) == 0) {
		if (fstat(fd, &stats) == 0 && stats.st_mode != expected.st_mode) {
			if (wrong++ == 0)
				printf("mode %o instead of %o\n",
					(unsigned int) stats.st_mode, (unsigned int) expected.st_mode);
		}
	}

	return status != 0 || wrong != 0;
}
