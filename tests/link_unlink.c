#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <unistd.h>

/* link_unlink FILE NAME COUNT [follow]: make NAME a hard link of FILE,
 * then remove it, COUNT times.  Exit with the errno of the first failure,
 * or 0.  With "follow", FILE is followed if it is a symbolic link.  */
int main(int argc, char **argv)
{
	int flags = argc > 4 ? AT_SYMLINK_FOLLOW : 0;
	int i;

	if (argc < 4)
		return EXIT_FAILURE;

	for (i = 0; i < atoi(argv[3]); i++) {
		if (   linkat(AT_FDCWD, argv[1], AT_FDCWD, argv[2], flags) < 0
		    || unlink(argv[2]) < 0)
			return errno;
	}

	return EXIT_SUCCESS;
}
