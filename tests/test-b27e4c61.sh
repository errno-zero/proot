if [ -z "$(which mcookie)" ] || [ -z "$(which stat)" ] || [ -z "$(which chmod)" ] || [ -z "$(which id)" ]; then
    exit 125;
fi

# Root isn't subject to the permissions of a file, nothing is emulated.
if [ "$(id -u)" -eq 0 ]; then
    exit 125;
fi

# With -0 the permissions of the directories a path leads through are
# relaxed, then restored once the syscall is done.  "." and "dir/." lead
# through the very directory they name, so its former mode was restored
# over the one chmod(2) had just set: chmod(1) reported a success, but
# nothing had changed.

DIR=${TMPDIR:?}/$(mcookie)
mkdir -p "${DIR}/a" "${DIR}/b" "${DIR}/c" "${DIR}/d/e"
touch "${DIR}/d/file"
ln -s ../d/file "${DIR}/c/link"

set +e
RESULT=$(${PROOT} -0 sh -c '
cd "$1" || exit 1
chmod 555 a b d; chmod 600 c d/e; chmod 444 d/file

(cd a; chmod 755 .)
chmod 755 b/.
(cd c; chmod 750 .)
chmod 711 d/e/../../d/e

# The other ones still get their own mode back.
chmod 640 c/link
chmod 777 d/missing 2> /dev/null
' sh "${DIR}" 2>&1)
MODES=$(cd "${DIR}" && stat -c %a a b c d d/e d/file | tr '\n' ' ')
set -e

chmod -R u+rwX "${DIR}"
rm -rf "${DIR}"

if [ -n "${RESULT}" ] || [ "${MODES}" != "755 755 750 555 711 640 " ]; then
    echo "${RESULT}"
    echo "${MODES}"
    exit 1
fi

exit 0
