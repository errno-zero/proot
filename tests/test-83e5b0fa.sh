if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which ln)" ] || [ -z "$(which touch)" ]; then
    exit 125;
fi

# link2symlink leaves the files it makes out of the listings.  It didn't
# recognize them while the link count of their file was changing: a
# program that copies a directory, git-clone(1) for instance, failed since
# it couldn't find a file that was listed.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
mkdir -p "${DIR}/links"

# A killed PRoot can't remove its temporary files.
export PROOT_TMP_DIR="${DIR}"

if ! gcc "${SCRIPT_DIR}/list_while_linked.c" -o "${DIR}/list_while_linked" >/dev/null 2>&1 \
|| ! gcc "${SCRIPT_DIR}/link_unlink.c" -o "${DIR}/link_unlink" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

cd "${DIR}"
touch links/file
${PROOT} -l ln links/file links/kept

# With the same PRoot, then with another one.
STATUS=0
${PROOT} -l sh -c './link_unlink links/file links/name 100000 & ./list_while_linked links 3; STATUS=$?; kill $!; exit ${STATUS}' || STATUS=1

${PROOT} -l ./link_unlink links/file links/other 100000 &
PID=$!
${PROOT} -l ./list_while_linked links 3 || STATUS=1
kill -KILL ${PID}
wait ${PID} || true

cd /
rm -rf "${DIR}"
exit ${STATUS}
