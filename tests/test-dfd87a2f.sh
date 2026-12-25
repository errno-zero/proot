if [ -z "$(which mcookie)" ] || [ -z "$(which stat)" ] || [ -z "$(which mkfifo)" ] || [ -z "$(which timeout)" ] || [ -z "$(which id)" ]; then
    exit 125;
fi

# Root isn't subject to the permissions of a file, nothing is emulated.
if [ "$(id -u)" -eq 0 ]; then
    exit 125;
fi

# Two PRoots don't know which permissions the other one has relaxed.
# If the first one only added those it needs to read, the second one would
# still have to add those to write.  It would take the mode it finds for
# the original one, and restore it after the first one is done: a file or
# directory with the mode 0000 would keep some permissions for good.

DIR=${TMPDIR:?}/$(mcookie)
mkdir -p "${DIR}/closed"
mkfifo "${DIR}/read" "${DIR}/write"

# These lead through the closed directory, the FIFOs themselves remain
# reachable from here.
ln -s ../read ../write "${DIR}/closed"

mode() {
    stat -c %a "${DIR}/closed"
}

# Wait until the mode matches the pattern $1, but 2 seconds at most.
wait_mode() {
    i=0
    while [ $i -lt 40 ]; do
        case "$(mode)" in
            $1) break ;;
        esac
        sleep 0.05
        i=$((i + 1))
    done
}

for NO_SECCOMP in "" PROOT_NO_SECCOMP=1; do
    chmod 0 "${DIR}/closed"

    # Both wait in open(2) for the other end of their FIFO.
    env ${NO_SECCOMP} timeout -s KILL 20 ${PROOT} -0 sh -c ': < "$1"' sh "${DIR}/closed/read" &
    READER=$!
    wait_mode "[1-9]*"

    env ${NO_SECCOMP} timeout -s KILL 20 ${PROOT} -0 sh -c ': > "$1"' sh "${DIR}/closed/write" &
    WRITER=$!
    wait_mode 700
    sleep 0.2

    # The first one has to be done first.  This may take the permissions
    # away from the second one, if it is very late: only the mode matters.
    # It must not wait forever in this case, so keep the FIFOs open.
    set +e
    exec 3<> "${DIR}/read"
    wait ${READER}
    READER=$?
    exec 3<> "${DIR}/write"
    wait ${WRITER}
    exec 3>&-
    MODE=$(mode)
    set -e

    chmod 700 "${DIR}/closed"

    if [ ${READER} -ne 0 ] || [ "${MODE}" != 0 ]; then
        rm -rf "${DIR}"
        echo "status ${READER}, mode ${MODE}"
        exit 1
    fi
done

rm -rf "${DIR}"
exit 0
