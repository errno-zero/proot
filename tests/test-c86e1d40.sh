if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ]; then
    exit 125;
fi

# With link2symlink, PRoot aborted when linkat(2) was asked to follow an
# empty path, and all its programs were killed: "ln -L '' x" was enough.

DIR=${TMPDIR:?}/$(mcookie).l2s
mkdir "${DIR}"

cat > "${DIR}/link_empty.c" <<'EOF'
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

int main(void)
{
	int fd = open(".", O_RDONLY);

	/* AT_EMPTY_PATH needs a capability, or a file this process has
	 * opened itself.  A directory can't be linked in any case.  */
	printf("%d", linkat(AT_FDCWD, "", AT_FDCWD, "x", AT_SYMLINK_FOLLOW) < 0 && errno == ENOENT);
	printf("%d", linkat(fd, "", AT_FDCWD, "x", AT_SYMLINK_FOLLOW | AT_EMPTY_PATH) < 0);
	printf("%d", linkat(AT_FDCWD, "", AT_FDCWD, "x", 0) < 0 && errno == ENOENT);
	printf("%d\n", access("x", F_OK) < 0);
	return 0;
}
EOF

if ! gcc "${DIR}/link_empty.c" -o "${DIR}/link_empty" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

RESULT=$(${PROOT} -l -w "${DIR}" ./link_empty 2>&1) || true

rm -rf "${DIR}"

if [ "${RESULT}" != "1111" ]; then
    echo "${RESULT}"
    exit 1
fi

exit 0
