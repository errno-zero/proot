if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ]; then
    exit 125;
fi

# A hard-linked file gets another name when one of its names is removed or
# replaced.  A process that was opening this name then got ENOENT, even
# with O_CREAT, or made a new file at the former place of the file: nobody
# ever read it, and link(2) failed from then on.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc "${SCRIPT_DIR}/open_while_replaced.c" -o "${DIR}/open_while_replaced" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

# A file can still be missed: its name may be replaced with a hard link, and
# then again, before the kernel looks for it.  This is unlikely, one of
# these runs may fail, but several of them do without this fix.
NB_FAILED=0
for HOW in replace remove; do
    for I in 1 2 3 4 5 6 7 8; do
        mkdir "${DIR}/open"
        ${PROOT} -l "${DIR}/open_while_replaced" "${DIR}/open" 2000 ${HOW} || NB_FAILED=$((NB_FAILED + 1))
        rm -rf "${DIR}/open"
    done
done

rm -rf "${DIR}"

[ ${NB_FAILED} -le 1 ]
