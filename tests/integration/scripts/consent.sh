#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Test consent_command: `consent.sh <component> <version> <release>`. It keeps its marks next to
# itself (the tests run a copy): calls (one line per call: component, version, release). Its
# answer is the line of the file "answers" (next to it) for this call, the last line once they are
# used up:
#   "<exit code> [<first output line>]"  prints the line (if any) and exits with the code;
#   "sleep"        records the pid of a child in sleep.pid and waits (the agent ends it);
#   "ignore-term"  the same, with SIGTERM ignored (the time limit kills the process group);
#   "wait <exit code> <first output line>"  creates the file "waiting" (no output: the answer
#                  must stay its first line) and waits until the file "go" exists, then answers.
here=$(dirname "$0")
printf '%s %s %s\n' "$1" "$2" "$3" >>"$here/calls"
n=$(wc -l <"$here/calls")
answer=$(sed -n "${n}p" "$here/answers")
[ -n "$answer" ] || answer=$(tail -n 1 "$here/answers")

case "$answer" in
sleep)
    echo "asking the user"
    sleep 300 &
    echo $! >"$here/sleep.pid"
    wait
    exit 0
    ;;
ignore-term)
    trap '' TERM
    echo "asking the user"
    sleep 300 &
    echo $! >"$here/sleep.pid"
    wait
    exit 0
    ;;
wait\ *)
    answer=${answer#wait }
    : >"$here/waiting"
    while [ ! -e "$here/go" ]; do sleep 0.2; done
    ;;
esac

code=${answer%% *}
if [ "$answer" != "$code" ]; then
    rest=${answer#"$code"}
    printf '%s\n' "${rest# }"
fi
echo "answered $code"
exit "$code"
