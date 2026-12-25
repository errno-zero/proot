if [ -z "$(which mcookie)" ] || [ -z "$(which sleep)" ] || [ -z "$(which awk)" ] || [ -z "$(which seq)" ] || [ -z "$(which setsid)" ] || [ -z "$(which env)" ] || [ -z "$(which cat)" ]; then
    exit 125;
fi

# PRoot ignored SIGTERM, so "kill", a service manager or
# Process.destroy() of an Android app didn't end it, nor any of its
# tracees.
#
# PRoot passes SIGTERM on to the program it was asked to run, which can
# clean up, then to the processes this one leaves behind.  If the whole
# process group is signaled, as timeout(1) does, they must not get it
# twice.  PRoot still ignores SIGTERM when a tracee sends it, to its parent
# or to its process group: PRoot is not supposed to be visible there.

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

# Wait until the file $1 has the line $2.
wait_for() {
    for I in $(seq 1 100); do
        case " $(echo $(cat "$1" 2>/dev/null)) " in
        *" $2 "*) return 0;;
        esac
        sleep 0.1
    done
    fail "$2 is missing"
}

# Start PRoot in a process group of its own, with a script that writes
# to the file $1 once it is ready.
start() {
    rm -f "${FILE}"*
    env ${ENVIRONMENT} setsid ${PROOT} sh -c "$1" sh "${FILE}" &
    PROOT_PID=$!

    wait_for "${FILE}" ready
}

# Check that PRoot ends, with the status $1.
check_end() {
    for I in $(seq 1 100); do
        is_running ${PROOT_PID} || break
        sleep 0.1
    done
    is_running ${PROOT_PID} && fail "PRoot is still running"

    STATUS=0
    wait ${PROOT_PID} || STATUS=$?
    [ ${STATUS} -eq $1 ] || fail "PRoot exited with ${STATUS}"
}

# The clean-up needs another process, which must not get SIGTERM, and it
# would start again if this script got SIGTERM twice.
CLEAN='
    trap "echo caught >> \"$1\"; sleep 0.5 && echo saved >> \"$1\"; exit 7" TERM
    echo ready > "$1"
    while :; do sleep 0.1; done
'

# The second process would end without its clean-up if it got SIGTERM twice.
# It gets SIGTERM once the program is gone, unless the group is signaled.
LEFT='
    trap "sleep 0.2; echo program >> \"$1\"; exit 7" TERM
    (
        trap "trap - TERM; echo left >> \"$1\"; sleep 0.5; echo saved >> \"$1\"; exit 7" TERM
        echo ready > "$1"
        while :; do sleep 0.1; done
    ) &
    while :; do sleep 0.1; done
'

# This one goes on when it gets SIGTERM for the first time.
TWICE='
    trap "echo caught >> \"$1\"; trap \"echo again >> \\\"$1\\\"; exit 7\" TERM" TERM
    echo ready > "$1"
    while :; do sleep 0.1; done
'

# PRoot can't see that this program gets SIGTERM.
if [ -n "$(which gcc)" ]; then
    cat > "${DIR}/sigwait.c" <<'EOF'
#include <fcntl.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>

int main(int argc, char *argv[])
{
	sigset_t set;
	int signum;
	int fd;

	sigemptyset(&set);
	sigaddset(&set, SIGTERM);
	if (argc != 2 || sigprocmask(SIG_BLOCK, &set, NULL) < 0)
		return EXIT_FAILURE;

	fd = open(argv[1], O_WRONLY | O_CREAT, 0600);
	if (fd < 0 || write(fd, "ready\n", 6) != 6)
		return EXIT_FAILURE;

	if (sigwait(&set, &signum) != 0)
		return EXIT_FAILURE;

	/* There must not be another one.  */
	usleep(800000);
	sigpending(&set);
	return sigismember(&set, SIGTERM) ? EXIT_FAILURE : 7;
}
EOF
    gcc "${DIR}/sigwait.c" -o "${DIR}/sigwait"
fi

check() {
    ENVIRONMENT=$1
    FILE=${DIR}/$1

    start "${CLEAN}"
    kill -s TERM ${PROOT_PID}
    check_end 7
    [ "$(echo $(cat "${FILE}"))" = "ready caught saved" ] || fail "no clean-up"

    # This is what timeout(1) does.
    start "${CLEAN}"
    kill -s TERM ${PROOT_PID}
    kill -s TERM -- -${PROOT_PID}
    check_end 7
    [ "$(echo $(cat "${FILE}"))" = "ready caught saved" ] || fail "no clean-up in the group"

    start "${LEFT}"
    kill -s TERM ${PROOT_PID}
    check_end 7
    [ "$(echo $(cat "${FILE}"))" = "ready program left saved" ] || fail "no clean-up of the process left behind"

    start "${LEFT}"
    kill -s TERM -- -${PROOT_PID}
    check_end 7
    wait_for "${FILE}" program
    wait_for "${FILE}" saved

    # The program PRoot was asked to run may be gone already.
    for TARGET in "" -; do
        start '
            (
                trap "trap - TERM; sleep 0.3; exit 5" TERM
                echo ready > "$1"
                while :; do sleep 0.1; done
            ) &
            exit 3
        '
        sleep 0.2
        kill -s TERM -- ${TARGET}${PROOT_PID}
        check_end 5
    done

    # A tracee can't end the other ones this way.
    env ${ENVIRONMENT} setsid ${PROOT} sh -c '
        trap "exit 1" TERM
        sh -c "trap : TERM; kill \$1" sh $PPID
        sleep 0.3 &
        wait
    ' || fail "PRoot passed on the SIGTERM of a tracee"

    # The ones PRoot gets at once count as one, a later one doesn't.
    start "${TWICE}"
    kill -s TERM ${PROOT_PID}
    kill -s TERM ${PROOT_PID}
    wait_for "${FILE}" caught
    sleep 0.5
    is_running ${PROOT_PID} || fail "PRoot passed SIGTERM on twice"
    kill -s TERM ${PROOT_PID}
    check_end 7
    [ "$(echo $(cat "${FILE}"))" = "ready caught again" ] || fail "no second SIGTERM"

    [ -x "${DIR}/sigwait" ] || return 0
    start "exec \"${DIR}/sigwait\" \"\$1\""
    kill -s TERM -- -${PROOT_PID}
    check_end 7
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
