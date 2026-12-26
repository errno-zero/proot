if [ -z "$(which mcookie)" ] || [ -z "$(which sleep)" ] || [ -z "$(which awk)" ] || [ -z "$(which seq)" ] || [ -z "$(which setsid)" ] || [ -z "$(which grep)" ] || [ -z "$(which mkfifo)" ]; then
    exit 125;
fi

# PRoot ignored SIGTERM, so "kill", a service manager or
# Process.destroy() of an Android app didn't end it, nor any of its
# tracees.  It must not kill them at once either: they have to be able to
# clean up, even if the whole process group is signaled, as timeout(1)
# does.
#
# PRoot passes SIGTERM on, kills the tracees that are left after a
# second, or when it gets SIGTERM again, and still ignores it when a
# tracee sends it, to its parent or to its process group: PRoot is not
# supposed to be visible there.  It exits with the status of the program it
# was asked to run then, unless it had to kill something.  Processes that
# are stopped are resumed, they couldn't clean up otherwise.

DIR=${TMPDIR:?}/$(mcookie)
mkdir "${DIR}"
STATUS=0

# The state of a process, empty once it is gone: a killed one is a
# zombie until its new parent reaps it.
is_running() {
    case "$(awk '{ print $3 }' /proc/"$1"/stat 2>/dev/null || true)" in
    "" | Z) return 1;;
    esac
}

fail() {
    echo "$1"
    kill -KILL ${PROOT_PID} 2>/dev/null || true
    exit 1
}

# Start PRoot in a process group of its own, with a script that writes
# to the file $1 once it is ready.
start() {
    rm -f "${FILE}"*
    env ${ENVIRONMENT} setsid ${PROOT} sh -c "$1" sh "${FILE}" &
    PROOT_PID=$!

    for I in $(seq 1 100); do
        [ -s "${FILE}" ] && break
        sleep 0.1
    done
    [ -s "${FILE}" ] || fail "PRoot was ended by its tracee"
}

# Check that PRoot ends in $1 tenths of a second, with the status $2.
check_end() {
    for I in $(seq 1 $1); do
        is_running ${PROOT_PID} || break
        sleep 0.1
    done
    is_running ${PROOT_PID} && fail "PRoot is still running"

    STATUS=0
    wait ${PROOT_PID} || STATUS=$?
    [ ${STATUS} -eq $2 ] || fail "PRoot exited with ${STATUS}"
}

# Check that all the processes the script has reported are gone.
check_pids() {
    for PID in $(cat "${FILE}"); do
        is_running ${PID} && fail "${PID} is still running"
    done
    return 0
}

# The clean-up needs another process, which must not get SIGTERM, and it
# would start again if this script got SIGTERM twice.
CLEAN='
    trap "echo caught >> \"$1\"; sleep 0.2 && echo saved >> \"$1\"; exit 7" TERM
    echo ready > "$1"
    while :; do sleep 0.1; done
'

# Both processes are stopped when PRoot gets SIGTERM, as a job suspended
# with ^Z.
STOPPED='
    stop() {
        sh -c "kill -STOP \$PPID"
        while :; do sleep 0.1; done
    }
    (trap "echo caught >> \"$1\"; exit" TERM; echo ready > "$1"; stop) &
    trap "wait; echo saved >> \"$1\"; exit 7" TERM
    stop
'

# Both processes ignore SIGTERM, and new ones appear all the time.
IGNORE='
    trap "" TERM
    kill $PPID
    sleep 60 &
    echo $$ $! > "$1.new"; mv "$1.new" "$1"
    while :; do true & (true); done
'

# This is ended by SIGTERM.  The other process ignores it, and exits with
# 0 once PRoot knows that the first one is gone.
LAST='
    trap "" TERM
    (while kill -0 $$ 2>/dev/null; do sleep 0.1; done) &
    trap - TERM
    echo ready > "$1"
    sleep 60
'

# A second SIGTERM would end the clean-up of these processes.  When there
# are many of them, some get the first one before PRoot does.  They wait in
# read(2) and open(2) without a process of their own, since Android doesn't
# let an app have many.
GROUP='
    mkfifo "$1.never" "$1.later"
    exec 3<> "$1.never"
    clean_up() {
        trap "trap - TERM; : < \"$1.later\"; echo saved >> \"$1\"; exit" TERM
        echo ready >> "$1.new"
        read -r LINE <&3
    }
    for I in $(seq 1 8); do clean_up "$1" & done
    while [ $(grep -c ready "$1.new" 2>/dev/null) != 8 ]; do sleep 0.1; done
    trap "sleep 0.3; exec 4<> \"$1.later\"; wait; exit 7" TERM
    mv "$1.new" "$1"
    wait
'

check() {
    ENVIRONMENT=$1
    FILE=${DIR}/$1

    start "${CLEAN}"
    kill -s TERM ${PROOT_PID}
    check_end 20 7
    [ "$(echo $(cat "${FILE}"))" = "ready caught saved" ] || fail "no clean-up"

    # This is what timeout(1) does.
    start "${CLEAN}"
    kill -s TERM ${PROOT_PID}
    kill -s TERM -- -${PROOT_PID}
    check_end 20 7
    [ "$(echo $(cat "${FILE}"))" = "ready caught saved" ] || fail "no clean-up in the group"

    start "${GROUP}"
    kill -s TERM -- -${PROOT_PID}
    check_end 20 7
    [ "$(grep -c saved "${FILE}")" = 8 ] || fail "clean-up ended in the group"

    for TARGET in "" -; do
        start "${STOPPED}"
        sleep 0.2
        kill -s TERM -- ${TARGET}${PROOT_PID}
        check_end 20 7
        [ "$(echo $(cat "${FILE}"))" = "ready caught saved" ] || fail "no clean-up once stopped"
    done

    start "${LAST}"
    kill -s TERM ${PROOT_PID}
    check_end 20 143

    # The program PRoot was asked to run may be gone already.
    start '(trap "exit 0" TERM; while :; do sleep 0.1; done) &
           echo $! > "$1.new"; mv "$1.new" "$1"; exit 3'
    sleep 0.2
    kill -s TERM ${PROOT_PID}
    check_end 20 3

    # This doesn't put off the end.
    start "${LAST}"
    for I in $(seq 1 100); do
        kill -s TERM ${PROOT_PID} 2>/dev/null || break
        sleep 0.01
    done
    check_end 0 143

    start "${IGNORE}"
    kill -s TERM ${PROOT_PID}
    sleep 0.5
    is_running ${PROOT_PID} || fail "PRoot didn't wait"
    check_end 15 143
    check_pids

    # The time is not over yet here.
    start "${IGNORE}"
    kill -s TERM ${PROOT_PID}
    sleep 0.2
    kill -s TERM ${PROOT_PID}
    check_end 5 143
    check_pids
}

# The process PRoot starts for shared memory is not visible either.
if [ -n "$(which ipcmk)" ]; then
    setsid ${PROOT} --sysvipc sh -c '
        trap "" TERM
        ipcmk -M 1 || exit 0
        kill 0
        ipcmk -M 1
    ' || STATUS=1
fi

(check PROOT_UNUSED=1) &
PID1=$!
(check PROOT_NO_SECCOMP=1) &
PID2=$!

wait ${PID1} || STATUS=1
wait ${PID2} || STATUS=1

rm -rf "${DIR}"
exit ${STATUS}
