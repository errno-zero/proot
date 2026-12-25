if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which ln)" ] || [ -z "$(which touch)" ]; then
    exit 125;
fi

# link2symlink renames a file each time its link count changes.  When it
# did so after it had translated the path for another process, but before
# the kernel looked for the file, this process got ENOENT for a file that
# was there all the time, or it wrote to a new file nobody ever read.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc "${SCRIPT_DIR}/use_while_linked.c" -o "${DIR}/use_while_linked" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

cd "${DIR}"
touch file
STATUS=0
${PROOT} -l ln file kept
${PROOT} -l ./use_while_linked file name 2000 || STATUS=1

cd /
rm -rf "${DIR}"

exit ${STATUS}
