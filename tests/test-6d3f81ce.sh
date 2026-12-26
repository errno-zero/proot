if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which ln)" ]; then
    exit 125;
fi

# A hard link that was removed while its directory was listed appeared as
# a symbolic link there: link2symlink waited for the end of the change,
# but it didn't expect the name to be gone by then.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
mkdir -p "${DIR}/links"

if ! gcc -shared -fPIC "${SCRIPT_DIR}/remove_while_listed.c" -o "${DIR}/remove.so" >/dev/null 2>&1 \
|| ! gcc "${SCRIPT_DIR}/list_while_linked.c" -o "${DIR}/list_while_linked" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

touch "${DIR}/links/file"
${PROOT} -l ln "${DIR}/links/file" "${DIR}/links/removed"

STATUS=0
LD_PRELOAD="${DIR}/remove.so" ${PROOT} -l "${DIR}/list_while_linked" "${DIR}/links" 0 || STATUS=$?

# PRoot is not dynamically linked, or its C library doesn't let another
# one replace these functions.
[ ! -L "${DIR}/links/removed" ] || STATUS=125

rm -rf "${DIR}"
exit ${STATUS}
