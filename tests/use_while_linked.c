/* use_while_linked FILE NAME COUNT
 *
 * Use FILE while another process makes NAME a hard link of it and removes
 * it COUNT times.  No syscall may fail, and FILE has to contain what was
 * written to it in the end.  What isn't as expected is printed, and the
 * exit status is 1 then.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int is_over(pid_t pid, int *status)
{
	return waitpid(pid, status, WNOHANG) != 0;
}

int main(int argc, char **argv)
{
	int failures[5] = { 0 };
	struct stat stats;
	int written = 0;
	int status = 1;
	pid_t pid;
	int fd;

	if (argc != 4)
		return EXIT_FAILURE;

	pid = fork();
	if (pid < 0)
		return EXIT_FAILURE;

	if (pid == 0) {
		int i;

		for (i = 0; i < atoi(argv[3]); i++) {
			if (link(argv[1], argv[2]) < 0 || unlink(argv[2]) < 0) {
				perror("link or unlink");
				_exit(EXIT_FAILURE);
			}
		}
		_exit(EXIT_SUCCESS);
	}

	while (!is_over(pid, &status)) {
		fd = open(argv[1], O_WRONLY | O_CREAT | O_APPEND, 0644);
		if (fd >= 0 && write(fd, "x", 1) == 1)
			written++;
		else
			failures[0]++;
		close(fd);

		fd = open(argv[1], O_RDONLY);
		if (fd < 0)
			failures[1]++;
		close(fd);

		if (access(argv[1], R_OK) < 0)
			failures[2]++;
		if (chmod(argv[1], 0644) < 0)
			failures[3]++;
		if (stat(argv[1], &stats) < 0)
			failures[4]++;
	}

	if (stat(argv[1], &stats) < 0 || stats.st_size != written) {
		printf("%d bytes written, %d in the file\n", written, (int) stats.st_size);
		status = 1;
	}

	if (failures[0] + failures[1] + failures[2] + failures[3] + failures[4] != 0) {
		printf("failures: append %d, read %d, access %d, chmod %d, stat %d\n",
			failures[0], failures[1], failures[2], failures[3], failures[4]);
		status = 1;
	}

	/* The flags PRoot changes are those of the kernel only.  */
	unlink(argv[2]);
	if (   open(argv[1], O_WRONLY | O_CREAT | O_EXCL, 0644) >= 0
	    || creat(argv[1], 0600) < 0
	    || stat(argv[1], &stats) < 0 || stats.st_size != 0
	    || (stats.st_mode & 0777) != 0644
	    || creat(argv[2], 0644) < 0) {
		printf("open(2) with O_CREAT doesn't work as usual\n");
		status = 1;
	}

	return status != 0;
}
