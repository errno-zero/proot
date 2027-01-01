if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which grep)" ] || [ -z "$(which cat)" ] || [ -z "$(which ls)" ] || [ ! -e /proc/self/fd/0 ]; then
    exit 125;
fi

# A file or directory that is opened through "/proc/self/fd/<FD>" has a
# position of its own.  With -0, PRoot duplicated the descriptor instead, so
# the two shared it: what was read through one was missing in the other.
# It has an access mode of its own too, Chromium relies on that.

DIR=${TMPDIR:?}/$(mcookie)
mkdir -p "${DIR}/directory"
echo content > "${DIR}/directory/file"
SCRIPT_DIR=$(dirname "$0")

if ! gcc "${SCRIPT_DIR}/reopen_memfd.c" -o "${DIR}/reopen_memfd" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

STATUS=0
for NO_SECCOMP in "" PROOT_NO_SECCOMP=1; do
    RESULT=$(env ${NO_SECCOMP} ${PROOT} -0 sh -c '
        exec 3< "$1/file" 4< "$1"
        cat /proc/self/fd/3
        cat /proc/self/fd/3
        cat <&3
        ls /proc/self/fd/4
        ls /proc/self/fd/4
        exec 5<> "$1/file" 6< /proc/self/fd/5
        (echo changed >&6) 2>/dev/null || echo read-only' sh "${DIR}/directory")

    if [ "$(echo ${RESULT})" != "content content content file file read-only" ]; then
        echo "got: ${RESULT}"
        STATUS=1
    fi

    # What is only written still shares the position, unlike on Linux: the
    # output of PRoot may be redirected to a file, and programs that log to
    # "/dev/stderr" would delete or overwrite what others have written.
    env ${NO_SECCOMP} ${PROOT} -0 sh -c 'echo 1; echo 2 > /proc/self/fd/1; echo 3' > "${DIR}/log"
    if [ "$(echo $(cat "${DIR}/log"))" != "1 2 3" ]; then
        echo "lost output: $(cat "${DIR}/log")"
        STATUS=1
    fi

    env ${NO_SECCOMP} ${PROOT} -0 "${DIR}/reopen_memfd" > "${DIR}/output" 2>&1 || true
    if ! grep -q '^ok$' "${DIR}/output"; then
        cat "${DIR}/output"
        STATUS=1
    fi
done

rm -rf "${DIR}"
exit ${STATUS}
