/* list_while_linked DIRECTORY SECONDS: list DIRECTORY, which only has to
 * contain regular files, again and again.  Exit with 1 if an entry isn't
 * one of them, or if its name starts with ".l2s.".  */
#define _GNU_SOURCE
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

int main(int argc, char **argv)
{
	int nb_internal = 0;
	int nb_links = 0;
	time_t end;

	if (argc != 3)
		return EXIT_FAILURE;

	end = time(NULL) + atoi(argv[2]);
	do {
		struct dirent *entry;
		DIR *directory;

		directory = opendir(argv[1]);
		if (directory == NULL)
			return EXIT_FAILURE;

		while ((entry = readdir(directory)) != NULL) {
			if (strncmp(entry->d_name, ".l2s.", 5) == 0) {
				if (nb_internal++ == 0)
					printf("%s is listed\n", entry->d_name);
			}
			else if (entry->d_type == DT_LNK) {
				if (nb_links++ == 0)
					printf("%s is a symbolic link\n", entry->d_name);
			}
		}
		closedir(directory);
	} while (time(NULL) < end);

	if (nb_internal + nb_links != 0)
		printf("internal files: %d, symbolic links: %d\n", nb_internal, nb_links);

	return nb_internal + nb_links != 0;
}
