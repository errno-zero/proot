if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which stat)" ]; then
    exit 125;
fi

# When two processes replaced, moved or removed the same name of a
# hard-linked file at once, link2symlink could decrement the link count for
# both.  The data was then deleted although the file still had a name.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
mkdir -p "${DIR}/one" "${DIR}/two" "${DIR}/shared"

if ! gcc "${SCRIPT_DIR}/replace_at_once.c" -o "${DIR}/replace_at_once" >/dev/null 2>&1 \
|| ! gcc "${SCRIPT_DIR}/blocked_renameat2.c" -o "${DIR}/blocked_renameat2" >/dev/null 2>&1 \
|| ! gcc "${SCRIPT_DIR}/renameat2.c" -o "${DIR}/renameat2" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

FAILED=0

# Two processes of the same PRoot.
${PROOT} -l -w "${DIR}/one" sh -c '../replace_at_once 500 1 ../barrier1 & ../replace_at_once 500 0 ../barrier1' || FAILED=1

# Each of them has a PRoot of its own.
replace() {
    ${PROOT} -l -w "${DIR}/two" ../replace_at_once 500 "$1" ../barrier2
}
replace 1 &
replace 0 || FAILED=1
wait

# The same with an l2s directory.
export PROOT_L2S_DIR="${DIR}/shared"
rm "${DIR}/barrier2"
replace 1 &
replace 0 || FAILED=1
wait
LEFT=$(ls -A "${DIR}/one"; ls -A "${DIR}/two"; ls -A "${DIR}/shared")

# PRoot makes these changes itself, an outer seccomp policy that raises
# SIGSYS for the flags of renameat2(2) must not kill it.
STATUS=0
"${DIR}/blocked_renameat2" true || STATUS=$?
if [ ${STATUS} -eq 0 ]; then
    unset PROOT_L2S_DIR
    RESULT=$("${DIR}/blocked_renameat2" ${PROOT} -l -w "${DIR}/one" sh -c '
        echo data > a; ln a b
        ../renameat2 b c 1; echo $?
        mv b c; cat a c; stat -c %h a; rm a; cat c
    ' 2>&1 | tr '\n' ' ')
    [ "${RESULT}" = "125 data data 2 data " ] || { echo "${RESULT}"; FAILED=1; }
fi

rm -rf "${DIR}"

if [ ${FAILED} -ne 0 ] || [ -n "${LEFT}" ]; then
    echo "${LEFT}"
    exit 1
fi

exit 0
