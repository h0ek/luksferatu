#!/bin/sh
set -eu
case "$0" in
    */*) directory=${0%/*} ;;
    *) directory=. ;;
esac
if [ ! -x /usr/bin/python3 ]; then
    printf '%s\n' 'Install Python 3 using your distribution package manager, then rerun uninstall.sh.' >&2
    exit 1
fi
exec /usr/bin/python3 -I "$directory/install-files.py" uninstall
