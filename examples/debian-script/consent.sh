#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Example consent_command of firmline-agent (docs/integration.md, "Asking the user before
# installing"). The agent runs it as `consent.sh <component> <version> <release>` after an update
# is downloaded and verified, before it installs it, and reads its exit code:
#   0  install now;
#   3  defer: the first line of the output is the number of seconds (1 to 2592000, 30 days; for
#      the longest deferral use 29 days, 2505600, so a device clock ahead does not lose it);
#   4  decline: the update of this release is never installed on this device.
#
# This example asks the device's user interface through two files. It writes the question
# ("<component> <version> <release>") in FIRMLINE_CONSENT_QUESTION; the user interface shows it and
# writes the user's answer in FIRMLINE_CONSENT_ANSWER: "install", "defer <seconds>" or "decline".
# When nobody answers within FIRMLINE_CONSENT_WAIT seconds, or the answer cannot be read, it
# defers by itself for one day: a failed result would count in the error threshold of the release
# on the platform. Keep FIRMLINE_CONSENT_WAIT below consent_timeout (default 3600 s).
# Nothing may be printed before the seconds of a deferral: they must be the first line.
set -u

question=${FIRMLINE_CONSENT_QUESTION:-/run/firmline/consent-question}
answer_file=${FIRMLINE_CONSENT_ANSWER:-/run/firmline/consent-answer}
wait_s=${FIRMLINE_CONSENT_WAIT:-3000}
one_day=86400

defer_one_day() { # the seconds first: an error message before them would be failed consent_failed
    echo "$one_day"
    exit 3
}

# /run is empty after every boot: the folder of the two files is made when missing.
mkdir -p "$(dirname "$question")" "$(dirname "$answer_file")" 2>/dev/null || defer_one_day
rm -f "$answer_file" # an answer left from an earlier question is not this one's
{ printf '%s %s %s\n' "$1" "$2" "$3" >"$question.tmp" && mv "$question.tmp" "$question"; } \
    2>/dev/null || defer_one_day

waited=0
while [ ! -s "$answer_file" ] && [ "$waited" -lt "$wait_s" ]; do
    sleep 1
    waited=$((waited + 1))
done
answer=$(head -n 1 "$answer_file" 2>/dev/null || true)
rm -f "$question" "$answer_file"

case "$answer" in
install)
    exit 0
    ;;
decline)
    exit 4
    ;;
"defer "*)
    seconds=${answer#defer }
    case "$seconds" in
    "" | *[!0-9]*) ;;
    *)
        if [ "${#seconds}" -le 7 ] && [ "$seconds" -ge 1 ] && [ "$seconds" -le 2592000 ]; then
            echo "$seconds"
            exit 3
        fi
        ;;
    esac
    ;;
esac
defer_one_day
