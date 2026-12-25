if [ -z "$(which mcookie)" ] || [ -z "$(which stat)" ] || [ -z "$(which mkfifo)" ] || [ -z "$(which timeout)" ] || [ -z "$(which id)" ]; then
    exit 125;
fi

# Root isn't subject to the permissions of a file, nothing is emulated.
if [ "$(id -u)" -eq 0 ]; then
    exit 125;
fi

# With -0 the permissions of the files a syscall names are relaxed until
# it is done.  They were only restored at the next stop of the process:
# as long as it computes, or waits in a syscall PRoot doesn't look at, a
# read-only file it has opened was writable for everything else, and
# stayed so when PRoot was killed.

DIR=${TMPDIR:?}/$(mcookie)
mkdir -p "${DIR}/closed"
mkfifo "${DIR}/ready"

# If the file can't be opened below, nothing is ever written to "ready",
# and this test wouldn't end.
set +e
RESULT=$(timeout -s KILL 60 ${PROOT} -0 sh -c '
cd "$1" || exit 1
exec 4<> ready

# The shell makes no syscall but write(2) once the file is open, until it
# is killed.  It does not wait in read(2): some versions of dash call
# pipe(2) before, and PRoot stops them there.
echo 1 > file; chmod 444 file
{ trap "exit 0" TERM; exec 3>> file; echo; while :; do :; done; } >&4 &
read -r _ <&4; stat -c %a file; kill $!; wait

# getcwd(3) needs a search permission the directory lacks.
chmod 600 closed
{ trap "exit 0" TERM; cd closed; pwd -P > /dev/null; echo; while :; do :; done; } >&4 &
read -r _ <&4; stat -c %a closed; kill $!; wait
' sh "${DIR}" 2>&1 | tr '\n' ' ')
set -e

chmod 755 "${DIR}/closed"
rm -rf "${DIR}"

if [ "${RESULT}" != "444 600 " ]; then
    echo "${RESULT}"
    exit 1
fi

exit 0
