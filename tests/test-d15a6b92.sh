if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which cat)" ] || [ -z "$(which stat)" ]; then
    exit 125;
fi

# Several PRoot processes can use the same rootfs, one per terminal for
# instance.  When two of them changed the link count of the same file at
# the same time, link(2) failed, or one of these changes was lost: the
# file was then deleted while it still had names, or never.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
mkdir -p "${DIR}/next" "${DIR}/former" "${DIR}/separate" "${DIR}/l2s"

if ! gcc "${SCRIPT_DIR}/link_unlink.c" -o "${DIR}/link_unlink" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi
gcc -shared -fPIC "${SCRIPT_DIR}/killed_rename.c" -ldl -o "${DIR}/slow.so" >/dev/null 2>&1 || true

set +e
RESULT=
for WHERE in next former separate; do
    cd "${DIR}/${WHERE}" || exit 1
    echo data > file
    ${PROOT} -l ln file kept

    # What PRoot has made next to the file is still used once this
    # variable is set.
    if [ ${WHERE} = former ]; then
        export PROOT_L2S_DIR="${DIR}/l2s"
    fi

    # With AT_SYMLINK_FOLLOW, as ln(1) does in Termux, PRoot is asked to
    # link the file itself.
    PIDS=
    for NAME in a b c; do
        [ ${NAME} != a ] && FOLLOW=follow || FOLLOW=
        ${PROOT} -l ../link_unlink file ${NAME} 700 ${FOLLOW} &
        PIDS="${PIDS} $!"
    done
    for PID in ${PIDS}; do
        wait ${PID}
        RESULT="${RESULT}$? "
    done

    RESULT="${RESULT}$(${PROOT} -l sh -c 'cat file kept; stat -c %h file; rm file kept; ls -A . ../l2s' | tr '\n' ' ')"
done

# Where two files can't be exchanged, the first hard link of a file moves it,
# then makes a symbolic link in its place.  Another PRoot that links this
# file in the meantime doesn't miss it.
if [ -e "${DIR}/slow.so" ]; then
    for WHERE in next separate; do
        [ ${WHERE} = next ] && unset PROOT_L2S_DIR || export PROOT_L2S_DIR="${DIR}/l2s"
        cd "${DIR}/${WHERE}"
        echo data > file
        ${PROOT} -l sh -c '
            echo > ready; I=0
            while [ -e file ] && [ $I -lt 100000 ]; do I=$((I + 1)); done
            ln file a
        ' &
        PID=$!
        while [ ! -e ready ]; do sleep 0.1; done
        env LD_PRELOAD="${DIR}/slow.so" SLOW=1 NO_EXCHANGE=1 ${PROOT} -l ln file b
        wait ${PID}
        RESULT="${RESULT}$? $(${PROOT} -l sh -c 'cat a; stat -c %h file; rm file a b ready' | tr '\n' ' ')"
    done
else
    RESULT="${RESULT}0 data 3 0 data 3 "
fi

# A tracee that has locked the directory doesn't block PRoot, nor does it
# slow down each change: these 51 ones would take 9 seconds otherwise.
unset PROOT_L2S_DIR
cd "${DIR}/next"
if [ -n "$(which flock)" ]; then
    START=$(date +%s)
    RESULT="${RESULT}$(${PROOT} -l sh -c 'echo data > file; (flock 9; ln file kept && ../link_unlink file a 25) 9< .; echo $?; cat kept' | tr '\n' ' ')"
    [ $(($(date +%s) - START)) -lt 5 ] || RESULT="${RESULT}slow "
else
    RESULT="${RESULT}0 data "
fi
set -e

cd /
rm -rf "${DIR}"

if [ "${RESULT}" != "0 0 0 data data 2 .:  ../l2s: 0 0 0 data data 2 .:  ../l2s: 0 0 0 data data 2 .:  ../l2s: 0 data 3 0 data 3 0 data " ]; then
    echo "${RESULT}"
    exit 1
fi

exit 0
