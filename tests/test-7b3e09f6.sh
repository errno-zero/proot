if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which ln)" ] || [ -z "$(which cat)" ] || [ -z "$(which stat)" ] || [ -z "$(which find)" ]; then
    exit 125;
fi

# link2symlink records the link count of a file in its name.  To change
# it, the file was renamed, then the symbolic link all its names go
# through was removed, and made again.  When PRoot was killed in the
# meantime, as Android does when it is short of memory, all the names
# were left dangling, and the data was out of reach.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

# A killed PRoot can't remove its temporary files.
export PROOT_TMP_DIR="${DIR}"

if ! gcc -shared -fPIC "${SCRIPT_DIR}/killed_rename.c" -o "${DIR}/killed.so" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

# Kill PRoot before its ${KILL_AT}-th step, while it changes the link
# count of a file.
interrupt() {
    rm -rf "${LINKS}"
    mkdir "${LINKS}"

    # The first hard link is not what this is about.
    ${PROOT} -l sh -c 'cd "$1" && echo data > a && ln a b' sh "${LINKS}"

    env LD_PRELOAD="${DIR}/killed.so" KILL_AT="${KILL_AT}" KILL_PATH="${LINKS}/" \
        ${PROOT} -l sh -c 'cd "$1" && ln b c && rm c && ln b d' sh "${LINKS}"
    STATUS=$?

    # The names that record a link count are always those of files: an
    # older PRoot, that may use them too, takes them for the data.
    RESULT=$(find "${LINKS}" -name '.l2s.a*.*' -type l)
}

check() {
    if [ "${RESULT}" != "$1" ]; then
        echo "killed at ${KILL_AT}: ${RESULT}"
        exit 1
    fi
}

# Whenever PRoot was killed, no name is lost and the file works as before.
# Exit with 1 if this isn't true, or with 2 if PRoot has made all its steps.
interrupt_and_check() {
    mkdir "${DIR}/${KILL_AT}" "${DIR}/${KILL_AT}/other"
    LINKS="${DIR}/${KILL_AT}/links"

    # The files of PRoot aren't listed: the pattern stays what it is.
    interrupt
    RESULT="${RESULT}$(${PROOT} -l sh -c '
        cd "$1" || exit 1
        echo .l2s.*
        read -r A < a; read -r B < b; echo "$A $B"
        ln a e && rm a; read -r B < b; read -r E < e; echo "$B $E"
        echo more >> b; { read -r E; read -r E; } < e; echo "$E"
        echo .l2s.*
    ' sh "${LINKS}" 2>&1 | tr '\n' ' ')"
    check ".l2s.* data data data data more .l2s.* "

    # Same thing when the directory is renamed first.  Once its names are
    # gone, it can be removed.
    interrupt
    RESULT="${RESULT}$(${PROOT} -l sh -c '
        cd "$1" && mv links moved
        read -r A < moved/a; read -r B < moved/b; echo "$A $B"
        mv moved/[a-d] other && rmdir moved && echo removed
    ' sh "${DIR}/${KILL_AT}" 2>&1 | tr '\n' ' ')"
    check "data data removed "

    [ ${STATUS} -ne 0 ] || exit 2
    exit 0
}

# Four at a time: starting a program takes long on a phone.
set +e
KILLED=0
COMPLETE=0
FAILED=0
FIRST=1
while [ ${COMPLETE} -eq 0 ] && [ ${FAILED} -eq 0 ] && [ ${FIRST} -lt 30 ]; do
    PIDS=
    for KILL_AT in $(seq ${FIRST} $((FIRST + 3))); do
        interrupt_and_check &
        PIDS="${PIDS} $!"
    done
    for PID in ${PIDS}; do
        wait ${PID}
        case $? in
            0) KILLED=$((KILLED + 1)) ;;
            2) COMPLETE=1 ;;
            *) FAILED=1 ;;
        esac
    done
    FIRST=$((FIRST + 4))
done

# The last run has to be a complete one.
if [ ${COMPLETE} -eq 0 ] || [ ${FAILED} -ne 0 ]; then
    rm -rf "${DIR}"
    exit 1
fi

LINKS="${DIR}/links"

# Nothing is done when two files are equally close to the recorded count.
mkdir "${LINKS}"
echo data > "${LINKS}/.l2s.a0001.0002"
echo other > "${LINKS}/.l2s.a0001.0004"
ln -s "${LINKS}/.l2s.a0001.0003" "${LINKS}/.l2s.a0001"
ln -s "${LINKS}/.l2s.a0001" "${LINKS}/a"
RESULT=$(${PROOT} -l sh -c 'cd "$1" && cat a || cat .l2s.a0001.0002 .l2s.a0001.0004' sh "${LINKS}" 2>/dev/null | tr '\n' ' ')
[ "${RESULT}" = "data other " ] || { echo "${RESULT}"; FAILED=1; }

# Nothing changes when the last step fails.
if [ ${KILLED} -ne 0 ]; then
    rm -rf "${LINKS}"
    mkdir "${LINKS}"
    ${PROOT} -l sh -c 'cd "$1" && echo data > a && ln a b' sh "${LINKS}"
    RESULT=$(env LD_PRELOAD="${DIR}/killed.so" NO_SPACE=1 ${PROOT} -l sh -c '
        cd "$1"; ln a c; echo $?; cat a b; stat -c %h a
    ' sh "${LINKS}" 2>/dev/null | tr '\n' ' ')
    [ "${RESULT}" = "1 data data 2 " ] || { echo "${RESULT}"; FAILED=1; }
fi
set -e

rm -rf "${DIR}"

[ ${FAILED} -eq 0 ] || exit 1

# PRoot is not dynamically linked, it can't be killed this way.
[ ${KILLED} -ne 0 ] || exit 125

exit 0
