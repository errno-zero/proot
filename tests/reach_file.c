#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* reach_file NAME...: read, overwrite, link, then remove each file, without
 * following symbolic links, and print what was possible.  */
int main(int argc, char **argv)
{
	char link_name[4096];
	struct stat stats;
	int fd;
	int i;

	for (i = 1; i < argc; i++) {
		printf("%s:", argv[i]);

		if (lstat(argv[i], &stats) == 0 && S_ISREG(stats.st_mode))
			printf(" %d links", (int) stats.st_nlink);

		fd = open(argv[i], O_RDONLY | O_NOFOLLOW);
		if (fd >= 0)
			printf(" read");
		close(fd);

		fd = open(argv[i], O_WRONLY | O_APPEND | O_NOFOLLOW);
		if (fd >= 0 && write(fd, "guest\n", 6) == 6)
			printf(" written");
		close(fd);

		snprintf(link_name, sizeof(link_name), "%s-link", argv[i]);
		if (   link(argv[i], link_name) == 0
		    && lstat(link_name, &stats) == 0 && S_ISREG(stats.st_mode))
			printf(" linked");
		unlink(link_name);

		if (unlink(argv[i]) == 0)
			printf(" removed");
		printf("\n");
	}

	return EXIT_SUCCESS;
}
