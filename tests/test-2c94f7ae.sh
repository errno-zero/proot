if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which stat)" ] || [ -z "$(which chmod)" ] || [ -z "$(which id)" ]; then
    exit 125;
fi

# Root isn't subject to the permissions of a file, nothing is emulated.
if [ "$(id -u)" -eq 0 ]; then
    exit 125;
fi

# With -0 a read-only file was made writable while it was renamed, linked
# or removed, although this only takes permissions on its directory.  The
# objects of a git repository are read-only: git-clone(1) links them, and
# gave up when it saw another mode, because of another git-clone(1).

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc "${SCRIPT_DIR}/watch_mode.c" -o "${DIR}/watch_mode" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

echo content > "${DIR}/file"
chmod 444 "${DIR}/file"

STATUS=0
${PROOT} -0 "${DIR}/watch_mode" "${DIR}/file" "${DIR}/name" || STATUS=1
${PROOT} -0 -l "${DIR}/watch_mode" "${DIR}/file" "${DIR}/name" || STATUS=1

# Nor does this concern the directory a symlink leads to.  Its ctime
# changes with its mode.
mkdir "${DIR}/target"
chmod 555 "${DIR}/target"
BEFORE=$(stat -c %z "${DIR}/target")
sleep 0.1

for OPTIONS in "-0" "-0 -l"; do
    ln -s target "${DIR}/link"
    ${PROOT} ${OPTIONS} sh -c 'mv "$1/link" "$1/moved" && rm -f "$1/moved"' sh "${DIR}" || STATUS=1
    if [ -L "${DIR}/link" ] || [ -L "${DIR}/moved" ] || [ "$(stat -c %z "${DIR}/target")" != "${BEFORE}" ]; then
        echo "target of a symlink, with ${OPTIONS}"
        STATUS=1
    fi
done

rm -rf "${DIR}"
exit ${STATUS}
