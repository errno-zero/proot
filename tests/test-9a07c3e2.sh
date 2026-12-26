if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which ln)" ] || [ -z "$(which cat)" ] || [ -z "$(which stat)" ]; then
    exit 125;
fi

# To make the first hard link of a file, link2symlink renamed this file,
# then made a symbolic link in its place.  When PRoot was killed in the
# meantime, as Android does when it is short of memory, the file was gone.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
mkdir -p "${DIR}/l2s"

# A killed PRoot can't remove its temporary files.
export PROOT_TMP_DIR="${DIR}"

# Not every kernel and file-system can exchange two files.
: > "${DIR}/p"
: > "${DIR}/q"
if ! gcc -shared -fPIC "${SCRIPT_DIR}/killed_rename.c" -ldl -o "${DIR}/killed.so" >/dev/null 2>&1 \
|| ! gcc "${SCRIPT_DIR}/renameat2.c" -o "${DIR}/renameat2" >/dev/null 2>&1 \
|| ! "${DIR}/renameat2" "${DIR}/p" "${DIR}/q" 2; then
    rm -rf "${DIR}"
    exit 125
fi

# Kill PRoot before each of its steps.
FAILED=0
KILLED=0
for L2S_DIR in "" "${DIR}/l2s"; do
    KILL_AT=1
    STATUS=137
    while [ ${STATUS} -ne 0 ] && [ ${KILL_AT} -lt 20 ]; do
        LINKS="${DIR}/links"
        mkdir "${LINKS}"
        echo data > "${LINKS}/a"

        STATUS=0
        env ${L2S_DIR:+PROOT_L2S_DIR="${L2S_DIR}"} \
            LD_PRELOAD="${DIR}/killed.so" KILL_AT=${KILL_AT} KILL_PATH="${LINKS}/" \
            ${PROOT} -l ln "${LINKS}/a" "${LINKS}/b" || STATUS=$?

        # Nothing that was left behind is in the way.
        RESULT=$(env ${L2S_DIR:+PROOT_L2S_DIR="${L2S_DIR}"} ${PROOT} -l sh -c '
            cd "$1"
            cat a; ln a c; stat -c %h c; rm a; cat c
            cd .. && rm -r "$1" && echo removed
        ' sh "${LINKS}" 2>&1 | tr '\n' ' ')
        case "${RESULT}" in
            "data 2 data removed ") [ ${STATUS} -ne 0 ] || FAILED=1 ;;
            "data 3 data removed ") ;;
            *) FAILED=1 ;;
        esac
        [ ${FAILED} -eq 0 ] || { echo "killed at ${KILL_AT}: ${RESULT}"; break; }

        [ ${STATUS} -eq 0 ] || KILLED=$((KILLED + 1))
        KILL_AT=$((KILL_AT + 1))
    done
    [ ${STATUS} -eq 0 ] || FAILED=1
done

# It also works in two steps.
mkdir "${DIR}/links"
RESULT=$(env LD_PRELOAD="${DIR}/killed.so" NO_EXCHANGE=1 ${PROOT} -l sh -c '
    cd "$1"
    echo data > a; ln a b; mv b c; stat -c %h a; rm a; cat c
' sh "${DIR}/links" 2>&1 | tr '\n' ' ')
[ "${RESULT}" = "2 data " ] || { echo "${RESULT}"; FAILED=1; }

rm -rf "${DIR}"

[ ${FAILED} -eq 0 ] || exit 1

# PRoot is not dynamically linked, it can't be killed this way.
[ ${KILLED} -ne 0 ] || exit 125

exit 0
