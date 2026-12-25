if [ -z "$(which mcookie)" ] || [ -z "$(which stat)" ] || [ -z "$(which ls)" ] || [ -z "$(which env)" ] || [ -z "$(which id)" ]; then
    exit 125;
fi

# Root isn't subject to the permissions of a file, nothing is emulated.
if [ "$(id -u)" -eq 0 ]; then
    exit 125;
fi

# With -0 the files and directories a syscall names were made writable
# until it was done, even when it only reads them.  Everything that
# looked at a read-only file in the meantime saw a wrong mode, and its
# ctime changed each time it was read, as it does for each chmod(2).

DIR=${TMPDIR:?}/$(mcookie)
mkdir -p "${DIR}/dir/sub"
echo content > "${DIR}/dir/file"
cp "$(which true)" "${DIR}/dir/true"
chmod 444 "${DIR}/dir/file"
chmod 555 "${DIR}/dir/true" "${DIR}/dir"

# The syscalls it makes are left out if there's no compiler.
gcc "$(dirname "$0")/look_at.c" -o "${DIR}/look_at" >/dev/null 2>&1 || true

BEFORE=$(stat -c %z "${DIR}/dir" "${DIR}/dir/file" "${DIR}/dir/true")
sleep 0.1

set +e
RESULT=$(${PROOT} -0 sh -c '
cd "$1" || exit 1
cat dir/file; ls -lA dir > /dev/null; test -r dir/file; dir/true
stat -f dir/file > /dev/null; readlink dir/file
(cd dir/sub && pwd -P > /dev/null)
if [ -x look_at ]; then ./look_at dir/true; fi
' sh "${DIR}" 2>&1)
AFTER=$(stat -c %z "${DIR}/dir" "${DIR}/dir/file" "${DIR}/dir/true")

# Root still can write to them, and read what nobody else can.
WRITE=$(${PROOT} -0 sh -c '
cd "$1" || exit 1
echo more >> dir/file; mkdir dir/new; test -w dir/file && test -d dir/new && echo written
chmod 0 dir/file; cat dir/file | tr "\n" " "
' sh "${DIR}" 2>&1)
set -e

chmod -R u+rwX "${DIR}"
rm -rf "${DIR}"

if [ "${RESULT}" != "content" ] || [ "${BEFORE}" != "${AFTER}" ] || [ "${WRITE}" != "written
content more " ]; then
    echo "${RESULT}"
    echo "${BEFORE}"
    echo "${AFTER}"
    echo "${WRITE}"
    exit 1
fi

exit 0
