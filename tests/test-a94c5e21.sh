if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which chmod)" ] || [ -z "$(which grep)" ] || [ -z "$(which id)" ]; then
    exit 125;
fi

# Root isn't subject to the permissions of a file, nothing is emulated.
if [ "$(id -u)" -eq 0 ]; then
    exit 125;
fi

# With -0 the permissions of read-only files and directories are relaxed
# for the syscalls that need it.  This used to last until the next syscall
# of the same process: a mode set by another one in between was lost, and
# processes that wrote to the same directory took the permissions away
# from each other.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc "${SCRIPT_DIR}/relaxed_modes.c" -o "${DIR}/relaxed_modes" >/dev/null 2>&1 \
|| ! gcc "${SCRIPT_DIR}/refuse.c" -o "${DIR}/refuse" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

STATUS=0
COUNT=0
# The policy of Android refuses chroot(2), PRoot emulates it elsewhere then.
REFUSE="../refuse chroot 0"
if ! (cd "${DIR}" && mkdir work && cd work && ${REFUSE} true); then
    REFUSE=
fi
for OPTIONS in "" PROOT_NO_SECCOMP=1 "${REFUSE}" "PROOT_NO_SECCOMP=1 ${REFUSE}"; do
    COUNT=$((COUNT + 1))
    WORK=${DIR}/work${COUNT}
    mkdir "${WORK}"
    if ! (cd "${WORK}" && env ${OPTIONS} ${PROOT} -0 ../relaxed_modes > ../output 2>&1) \
    || ! grep -q '^ok$' "${DIR}/output"; then
        echo "with \"${OPTIONS}\":"
        cat "${DIR}/output"
        STATUS=1
    fi
done

chmod -R u+rwx "${DIR}"
rm -rf "${DIR}"
exit ${STATUS}
