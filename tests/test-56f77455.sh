if [ -z "$(which mcookie)" ] || [ -z "$(which stat)" ] || [ -z "$(which ls)" ] || [ -z "$(which id)" ]; then
    exit 125;
fi

# Root isn't subject to the permissions of a file, nothing is emulated.
if [ "$(id -u)" -eq 0 ]; then
    exit 125;
fi

# With -0 the permissions of the directories a path leads through are
# relaxed, then restored once the syscall is done.  This was done for each
# process on its own: when several ones created files in the same
# read-only directory, the first one that was done took the permission
# away from the other ones, and they got EACCES.

DIR=${TMPDIR:?}/$(mcookie)

for NO_SECCOMP in "" PROOT_NO_SECCOMP=1; do
    mkdir "${DIR}"
    chmod 555 "${DIR}"

    set +e
    RESULT=$(env ${NO_SECCOMP} ${PROOT} -0 sh -c '
    cd "$1" || exit 1
    for process in 1 2 3 4; do
        (
            i=0
            while [ $i -lt 100 ]; do
                echo > $process.$i
                i=$((i + 1))
            done
        ) &
    done
    wait
    ' sh "${DIR}" 2>&1 | sort | uniq -c | head -n 3)
    COUNT=$(ls "${DIR}" | wc -l)
    MODE=$(stat -c %a "${DIR}")
    set -e

    chmod 755 "${DIR}"
    rm -rf "${DIR}"

    if [ -n "${RESULT}" ] || [ "${COUNT}" -ne 400 ] || [ "${MODE}" != 555 ]; then
        echo "${COUNT} files, mode ${MODE}"
        echo "${RESULT}"
        exit 1
    fi
done

exit 0
