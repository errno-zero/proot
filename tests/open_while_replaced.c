/* open_while_replaced DIRECTORY COUNT replace|remove
 *
 * Open the file "name" of DIRECTORY COUNT times while another process
 * replaces it with a new file and then with a hard link, or makes it a hard
 * link and removes it, all the time.  With O_CREAT, open(2) should always
 * find this file or make it, and without it too if it is only replaced.
 * Exit with 1 if it doesn't, or if the other process fails.
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int replace_name(void)
{
	return (   close(open("new", O_WRONLY | O_CREAT, 0644)) == 0
		&& rename("new", "name") == 0
		&& link("file", "new") == 0
		&& rename("new", "name") == 0);
}

static int remove_name(void)
{
	/* The other process may have made this file.  */
	return (link("file", "name") == 0 || errno == EEXIST) && unlink("name") == 0;
}

int main(int argc, char **argv)
{
	int nb_failures = 0;
	int nb_opens = 0;
	bool is_over = false;
	bool remove;
	pid_t pid;

	if (argc != 4 || chdir(argv[1]) < 0 || close(creat("file", 0644)) < 0)
		return EXIT_FAILURE;

	/* The first hard link of a file isn't what this is about.  */
	if (link("file", "other") < 0 || link("file", "name") < 0)
		return EXIT_FAILURE;

	remove = (strcmp(argv[3], "remove") == 0);

	pid = fork();
	if (pid < 0)
		return EXIT_FAILURE;

	if (pid == 0) {
		while (remove ? remove_name() : replace_name())
			;
		perror("can't change this name anymore");
		_exit(EXIT_FAILURE);
	}

	while (nb_opens < atoi(argv[2]) && !is_over) {
		int fd = open("name", O_WRONLY | O_CREAT, 0644);

		nb_failures += (fd < 0);
		close(fd);

		fd = open("name", O_RDONLY);
		nb_failures += (fd < 0 && !remove);
		close(fd);

		nb_opens += 2;
		is_over = (waitpid(pid, NULL, WNOHANG) != 0);
	}
	kill(pid, SIGKILL);

	if (!is_over && nb_failures == 0)
		return EXIT_SUCCESS;

	printf("%s: %d failures of %d\n", argv[3], nb_failures, nb_opens);
	return EXIT_FAILURE;
}
