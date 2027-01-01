/* Open a memfd again through /proc/self/fd, with the access mode it has.
 * The SELinux rules for the apps of Android allow them to read and write
 * such a file, but not to open it.  Prints "ok" on success.  */

#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

int main(void)
{
	char path[64], content[4] = "";
	const int memfd = syscall(SYS_memfd_create, "test", 0);
	int fd;

	if (memfd < 0)
		return 125;
	if (write(memfd, "abc", 3) != 3)
		return 1;

	snprintf(path, sizeof(path), "/proc/self/fd/%d", memfd);
	fd = open(path, O_RDWR);
	if (fd < 0) {
		perror(path);
		return 1;
	}
	if (pread(fd, content, 3, 0) != 3 || strcmp(content, "abc") != 0) {
		printf("read \"%s\"\n", content);
		return 1;
	}

	puts("ok");
	return 0;
}
