if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which cp)" ] || [ -z "$(which cat)" ]; then
    exit 125;
fi

# The names link2symlink gives to a file are symbolic links that record
# absolute host paths, so in a copy of a rootfs they still point to the
# files of the original one.  Removing or replacing such a name in the
# copy decremented the link count of the file in the original, which
# lost its data along with the last name in the copy.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
mkdir -p "${DIR}"

if ! gcc -static "${SCRIPT_DIR}/link.c" -o "${DIR}/link" >/dev/null 2>&1 \
|| ! gcc -static "${SCRIPT_DIR}/renameat2.c" -o "${DIR}/renameat2" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

# Kernels older than 3.15 have no renameat2(2).
: > "${DIR}/p"
if ! "${DIR}/renameat2" "${DIR}/p" "${DIR}/q" 0; then
    rm -rf "${DIR}"
    exit 125
fi

# Run a program in the rootfs $1.  L2S_NAME is empty, or the name of its
# l2s directory.
run() {
    ROOT="${DIR}/$1"; shift
    env ${L2S_NAME:+PROOT_L2S_DIR="${ROOT}/${L2S_NAME}"} ${PROOT} -l -w / -r "${ROOT}" "$@"
}

RESULT=
for L2S_NAME in "" l2s l2s/../l2s; do
    rm -rf "${DIR}/original" "${DIR}/copy"
    mkdir -p "${DIR}/original/l2s"
    cp "${DIR}/link" "${DIR}/renameat2" "${DIR}/original/"
    echo data > "${DIR}/original/a"
    run original /link /a /b
    run original /link /a /c
    BEFORE=$(cd "${DIR}/original" && ls -A . l2s)
    case "${BEFORE}" in
        *.l2s.a0001.0003*) ;;
        *) RESULT="${RESULT}not linked: ${BEFORE} " ;;
    esac

    cp -a "${DIR}/original" "${DIR}/copy"

    # One more name, then new files instead of all the names, as an
    # upgrade does.
    run copy /link /a /d || true
    for NAME in a b c; do
        echo new > "${DIR}/copy/new"
        run copy /renameat2 /new "/${NAME}" 0
    done

    AFTER=$(cd "${DIR}/original" && ls -A . l2s)
    RESULT="${RESULT}$(cat "${DIR}/original/a" "${DIR}/original/c" "${DIR}/copy/a" 2>&1 | tr '\n' ' ')"
    [ "${BEFORE}" = "${AFTER}" ] || RESULT="${RESULT}changed: ${AFTER}"
done

rm -rf "${DIR}"

if [ "${RESULT}" != "data data new data data new data data new " ]; then
    echo "${RESULT}"
    exit 1
fi

exit 0
