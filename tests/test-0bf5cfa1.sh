if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which grep)" ]; then
    exit 125;
fi

# The policy of Android refuses syscalls with SIGSYS.  PRoot swallows this
# signal, but if it is blocked, the kernel removes its handler beforehand,
# and it does so for all the threads.  The C libraries block all signals
# while they start a thread: a browser lost the handler its sandbox needs.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc "${SCRIPT_DIR}/full_mask.c" -o "${DIR}/full_mask" >/dev/null 2>&1 \
|| ! gcc "${SCRIPT_DIR}/refuse.c" -o "${DIR}/refuse" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

STATUS=0
"${DIR}/refuse" acct 0 true || STATUS=$?
if [ ${STATUS} -ne 0 ]; then
    rm -rf "${DIR}"
    exit ${STATUS}
fi

for NO_SECCOMP in "" PROOT_NO_SECCOMP=1; do
    env ${NO_SECCOMP} "${DIR}/refuse" acct 0 ${PROOT} "${DIR}/full_mask" > "${DIR}/output" 2>&1 || true
    if ! grep -q '^ok$' "${DIR}/output"; then
        cat "${DIR}/output"
        STATUS=1
    fi
done

# A nested PRoot can't look at the mask, and must not complain about it.  Only
# with seccomp: without it, a program in there may crash after a refused syscall,
# and none runs on Android 16.  This has nothing to do with the mask.
"${DIR}/refuse" acct 0 ${PROOT} ${PROOT} "${DIR}/full_mask" > "${DIR}/output" 2>&1 || true
if ! grep -q '^ok$' "${DIR}/output" || grep -q 'not supported' "${DIR}/output"; then
    cat "${DIR}/output"
    STATUS=1
fi

rm -rf "${DIR}"
exit ${STATUS}
