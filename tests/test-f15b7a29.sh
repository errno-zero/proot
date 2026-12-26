if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ]; then
    exit 125;
fi

# The kernel reports the former path of a removed file, followed by
# " (deleted)", for its descriptors.  When a hard-linked file had got this
# path in the meantime, link2symlink gave the size and the inode of this one
# to fstat(2) of such a descriptor.

DIR=${TMPDIR:?}/$(mcookie).l2s
mkdir "${DIR}"

cat > "${DIR}/stat_removed.c" <<'EOF'
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define SIZE 12345

static int create(const char *name, off_t size)
{
	int fd = open(name, O_RDWR | O_CREAT | O_EXCL, 0600);

	if (ftruncate(fd, size) < 0)
		perror(name);
	return fd;
}

static void check(const char *what, int fd)
{
	unsigned long long statx_buffer[32] = { 0 };
	struct stat stats;

	if (fstat(fd, &stats) < 0 || stats.st_size != SIZE || stats.st_nlink != 0)
		printf("%s: fstat: size %d, %d links\n", what, (int) stats.st_size, (int) stats.st_nlink);
	if (fstatat(fd, "", &stats, AT_EMPTY_PATH) < 0 || stats.st_size != SIZE || stats.st_nlink != 0)
		printf("%s: fstatat: size %d, %d links\n", what, (int) stats.st_size, (int) stats.st_nlink);
#ifdef SYS_statx
	/* In a struct statx, stx_nlink is at offset 16, stx_size at 40.  */
	if (   syscall(SYS_statx, fd, "", AT_EMPTY_PATH, 0x7ff, statx_buffer) == 0
	    && (statx_buffer[5] != SIZE || (unsigned int) statx_buffer[2] != 0))
		printf("%s: statx: size %llu, %u links\n", what, statx_buffer[5], (unsigned int) statx_buffer[2]);
#endif
}

int main(void)
{
	int removed = create("a", SIZE);
	int linked;

	/* A file, then a hard-linked one.  */
	unlink("a");
	close(create("a", 1));
	link("a", "b");
	check("file", removed);

	linked = create("c", SIZE);
	link("c", "d");
	unlink("c");
	unlink("d");
	close(create("c", 1));
	link("c", "d");
	check("hard link", linked);

	return 0;
}
EOF

if ! gcc "${DIR}/stat_removed.c" -o "${DIR}/stat_removed" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

RESULT=$(${PROOT} -l -w "${DIR}" ./stat_removed 2>&1) || true

rm -rf "${DIR}"

if [ -n "${RESULT}" ]; then
    echo "${RESULT}"
    exit 1
fi

exit 0
