if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which grep)" ]; then
    exit 125;
fi

# Firefox and Chromium install a seccomp filter of their own, that raises
# SIGSYS, and they answer the refused syscalls in the handler of this
# signal.  PRoot took each SIGSYS for one of the policy of Android and made
# these syscalls itself, so this handler was never called.

DIR=${TMPDIR:?}/$(mcookie)
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc "${SCRIPT_DIR}/own_filter.c" -o "${DIR}/own_filter" >/dev/null 2>&1 \
|| ! gcc "${SCRIPT_DIR}/refuse.c" -o "${DIR}/refuse" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

STATUS=0
"${DIR}/own_filter" || STATUS=$?
if [ ${STATUS} -ne 0 ]; then
    rm -rf "${DIR}"
    exit ${STATUS}
fi

for NO_SECCOMP in "" PROOT_NO_SECCOMP=1; do
    for OPTIONS in "" "-0"; do
        env ${NO_SECCOMP} ${PROOT} ${OPTIONS} "${DIR}/own_filter" > "${DIR}/output" 2>&1 || true
        if ! grep -q '^ok$' "${DIR}/output"; then
            cat "${DIR}/output"
            STATUS=1
        fi
    done

    # PRoot may run under such a filter itself: a program that has no handler
    # must not be killed then.
    env ${NO_SECCOMP} "${DIR}/refuse" acct 7 ${PROOT} "${DIR}/refuse" --call acct > "${DIR}/output" 2>&1 || true
    if ! grep -q '^ok$' "${DIR}/output"; then
        cat "${DIR}/output"
        STATUS=1
    fi
done

rm -rf "${DIR}"
exit ${STATUS}
