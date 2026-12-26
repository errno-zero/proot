if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which cat)" ] || [ -z "$(which ln)" ] || [ -z "$(which rm)" ]; then
    exit 125;
fi

# With link2symlink, a file that has several names and was bound on its own
# was lost at the place it was bound to as soon as it got another name, or
# lost one: its content is renamed each time.

DIR=${TMPDIR:?}/$(mcookie).l2s
mkdir "${DIR}"

cat > "${DIR}/bind.c" <<'EOF'
#include <sys/mount.h>
#include <unistd.h>

int main(int argc, char *argv[])
{
	if (argc < 4 || mount(argv[1], argv[2], "", MS_BIND, "") < 0)
		return 1;
	execvp(argv[3], &argv[3]);
	return 1;
}
EOF

if ! gcc "${DIR}/bind.c" -o "${DIR}/bind" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

CHANGE_COUNT='
    cat "$1"
    ln name2 name3 && cat "$1"
    rm name3 name2 && cat "$1"
    echo changed > "$1" && cat name1
    [ -f "$1" ] && [ ! -L "$1" ] && echo file
'
EXPECTED="content content content changed file"

# $1 is where the file is bound to, the others are the command.
check() {
    TARGET=$1
    shift
    rm -f "${DIR}"/name*
    echo content > "${DIR}/name1"
    : > "${DIR}/target"
    ${PROOT} -l -w "${DIR}" ln name1 name2
    RESULT=$("$@" sh -c "${CHANGE_COUNT}" sh "${TARGET}" 2>&1) || true
    [ "$(echo ${RESULT})" = "${EXPECTED}" ] || { echo "${TARGET}: ${RESULT}"; STATUS=1; }
}

STATUS=0
check "${DIR}/target" ${PROOT} -l -w "${DIR}" ./bind "${DIR}/name1" "${DIR}/target"
check "${DIR}/bound" ${PROOT} -l -w "${DIR}" -b "${DIR}/name1:${DIR}/bound"

rm -rf "${DIR}"
exit ${STATUS}
