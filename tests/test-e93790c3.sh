if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which stat)" ] || [ -z "$(which chmod)" ] || \
   [ -z "$(which cat)" ] || [ -z "$(which rm)" ]; then
    exit 125;
fi

# link2symlink copies a file that has no name, made with O_TMPFILE, when
# linkat(2) gives it one.  If its owner isn't allowed to read this file,
# linkat(2) reported a success, but the new name was a symbolic link to
# nothing: the content was lost.  With -0 the copy had the wrong mode.
# The file without a name has to keep its mode too.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
mkdir "${DIR}"

if ! gcc "${SCRIPT_DIR}/link_unnamed.c" -o "${DIR}/link_unnamed" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

# Not all kernels and filesystems have O_TMPFILE.
STATUS=0
(cd "${DIR}" && ./link_unnamed probe probe) || STATUS=$?
if [ ${STATUS} -eq 125 ]; then
    rm -rf "${DIR}"
    exit 125
fi

set +e
RESULT=$(cd "${DIR}" && for OPTIONS in "-l" "-0 -l"; do
    for MODE in 200 0 4311; do
        ${PROOT} ${OPTIONS} ./link_unnamed new content 7 "${MODE}" 2>&1
        echo "$? $(LC_ALL=C stat -c '%F %a' new) $(chmod 600 new 2>&1; cat new 2>&1)"
        rm -f new
    done
done)
set -e

rm -rf "${DIR}"

EXPECTED='0 regular file 200 content
0 regular file 0 content
0 regular file 4311 content
0 regular file 200 content
0 regular file 0 content
0 regular file 4311 content'

if [ "${RESULT}" != "${EXPECTED}" ]; then
    echo "${RESULT}"
    exit 1
fi

exit 0
