if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which ln)" ] || [ -z "$(which cat)" ]; then
    exit 125;
fi

# When the name a process was opening was replaced with a hard link at the
# same time, the kernel followed the symbolic links link2symlink had made.
# If the link count changed then, the file wasn't there, and with O_CREAT
# the kernel made a new one: nobody ever read it, and link(2) failed from
# then on.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc -shared -fPIC "${SCRIPT_DIR}/replace_when_seen.c" -ldl -o "${DIR}/replace.so" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

FAILED=0
REPLACED=0
for HOW in '>' '>>'; do
    mkdir "${DIR}/links"
    echo old > "${DIR}/links/file"
    echo ordinary > "${DIR}/links/name"
    ${PROOT} -l ln "${DIR}/links/file" "${DIR}/links/other"

    LD_PRELOAD="${DIR}/replace.so" ${PROOT} -l sh -c "echo new ${HOW} \"\$1\"" sh "${DIR}/links/name" || FAILED=1

    # Otherwise PRoot is not dynamically linked, or its C library doesn't
    # let another one replace these functions.
    if [ -L "${DIR}/links/name" ]; then
        REPLACED=1
        [ "${HOW}" = '>' ] && EXPECTED="new" || EXPECTED="old new"
        RESULT=$(${PROOT} -l sh -c 'cd "$1" && ln file more && cat other' sh "${DIR}/links" 2>&1 | tr '\n' ' ')
        [ "${RESULT}" = "${EXPECTED} " ] || { echo "${HOW}: ${RESULT}"; FAILED=1; }
    fi
    rm -rf "${DIR}/links"
done

rm -rf "${DIR}"

[ ${FAILED} -eq 0 ] || exit 1
[ ${REPLACED} -ne 0 ] || exit 125
exit 0
