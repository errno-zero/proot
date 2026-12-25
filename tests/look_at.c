/* look_at PROGRAM: execute PROGRAM with execveat(2), after naming it in
 * other syscalls that few programs make, and that only look at a file.
 * The kernel may lack them: PRoot translates their path in any case.  */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

/* Its number is the same on every architecture.  */
#ifndef SYS_open_tree
#define SYS_open_tree 428
#endif

int main(int argc, char **argv)
{
	/* A struct file_handle, not every C library has it.  */
	struct {
		unsigned int size;
		int type;
		unsigned char data[128];
	} handle = { .size = sizeof(handle.data) };
	int mount_id;

	if (argc != 2)
		return EXIT_FAILURE;

#ifdef SYS_name_to_handle_at
	syscall(SYS_name_to_handle_at, AT_FDCWD, argv[1], &handle, &mount_id, 0);
#endif
	syscall(SYS_open_tree, AT_FDCWD, argv[1], 0);

#ifdef SYS_execveat
	syscall(SYS_execveat, AT_FDCWD, argv[1], &argv[1], environ, 0);
	if (errno != ENOSYS) {
		perror(argv[1]);
		return EXIT_FAILURE;
	}
#endif
	return EXIT_SUCCESS;
}
