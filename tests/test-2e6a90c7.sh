if [ -z "$(which mcookie)" ] || [ -z "$(which gcc)" ] || [ -z "$(which ln)" ] || [ -z "$(which cat)" ]; then
    exit 125;
fi

# The names link2symlink gives to a file are symbolic links that record
# absolute host paths, and the kernel follows these paths on the host.  So
# a guest that made such a link through a symbolic link to a directory of
# another rootfs, that leads nowhere for the guest itself, could read and
# change the files there.

DIR=${TMPDIR:?}/$(mcookie).l2s
SCRIPT_DIR=$(dirname "$0")
GUEST="${DIR}/guest"
OTHER="${DIR}/other"
mkdir -p "${GUEST}/l2s"

if ! gcc -static "${SCRIPT_DIR}/reach_file.c" -o "${GUEST}/reach_file" >/dev/null 2>&1; then
    rm -rf "${DIR}"
    exit 125
fi

fill_other() {
    rm -rf "${OTHER}"
    mkdir "${OTHER}"
    echo secret > "${OTHER}/note"
    echo secret > "${OTHER}/.l2s.a0001.0002"
    ln -s "${OTHER}/.l2s.a0001.0002" "${OTHER}/.l2s.a0001"
    ln -s "${OTHER}/.l2s.a0001" "${OTHER}/a"
    ln -s "${OTHER}/.l2s.a0001" "${OTHER}/b"
}

# Nothing may change there.
check_other() {
    RESULT="${RESULT}
$(cat "${OTHER}/note" "${OTHER}/a" "${OTHER}/b" 2>&1 | tr '\n' ' ')"
}

fill_other
ln -s "${OTHER}" "${GUEST}/door"

# A file that isn't one of link2symlink, one that is, and the same from the
# intermediate on.
ln -s "${GUEST}/door/note" "${GUEST}/.l2s.note0001"
ln -s "${GUEST}/.l2s.note0001" "${GUEST}/note"
ln -s "${GUEST}/door/.l2s.a0001.0002" "${GUEST}/.l2s.a0001"
ln -s "${GUEST}/.l2s.a0001" "${GUEST}/a"
ln -s "${GUEST}/door/.l2s.a0001" "${GUEST}/b"

# These files are named like the ones they lead to.
mkdir "${GUEST}/named"
ln -s "${GUEST}/door/.l2s.a0001.0002" "${GUEST}/named/.l2s.a0001"

RESULT=$(${PROOT} -l -w / -r "${GUEST}" /reach_file /note /a /b /named/.l2s.a0001)
check_other

# The l2s directory is replaced while PRoot uses it.
cat > "${DIR}/replace.c" <<EOF
#include <stdio.h>
#include <unistd.h>
int main(void)
{
	if (rename("/l2s", "/former-l2s") < 0 || symlink("${OTHER}", "/l2s") < 0)
		return 1;
	return execl("/reach_file", "/reach_file", "/c", "/named/.l2s.a0001", NULL);
}
EOF
gcc -static "${DIR}/replace.c" -o "${GUEST}/replace"
ln -s "${GUEST}/l2s/.l2s.a0001" "${GUEST}/c"
ln -s "${GUEST}/l2s/.l2s.a0001.0002" "${GUEST}/named/.l2s.a0001"
fill_other
RESULT="${RESULT}
$(PROOT_L2S_DIR="${GUEST}/l2s" ${PROOT} -l -w / -r "${GUEST}" /replace)"
check_other

# A directory that was renamed can still have its former name this way, the
# hard links in it have recorded that one.
mkdir "${GUEST}/moved"
echo data > "${GUEST}/moved/.l2s.a0001.0002"
ln -s "${GUEST}/former/.l2s.a0001.0002" "${GUEST}/moved/.l2s.a0001"
ln -s "${GUEST}/former/.l2s.a0001" "${GUEST}/moved/a"
ln -s "${GUEST}/former/.l2s.a0001" "${GUEST}/moved/b"
ln -s moved "${GUEST}/former"
RESULT="${RESULT}
$(${PROOT} -l -w / -r "${GUEST}" /reach_file /moved/a)
$(${PROOT} -l cat "${GUEST}/moved/b" 2>&1)"

rm -rf "${DIR}"

if [ "${RESULT}" != "/note: removed
/a: removed
/b: removed
/named/.l2s.a0001: removed
secret secret secret 
/c: removed
/named/.l2s.a0001: removed
secret secret secret 
/moved/a: 2 links read written linked removed
data
guest" ]; then
    echo "${RESULT}"
    exit 1
fi

exit 0
