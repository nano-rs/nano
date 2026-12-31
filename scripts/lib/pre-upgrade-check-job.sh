#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# NAN-6339: the command of the Helm pre-upgrade check Job (both charts).
#
#   sh pre-upgrade-check-job.sh NAME VALUE...      psql settings for check.sql
#
# DATABASE_URL holds the password. A process list shows the arguments of every
# command, so the URL never becomes an argument: it is written to a libpq service
# file in memory ($CHECK_DIR), which only this user can read.
#
# It always ends with 0, so the check itself cannot fail an upgrade.
umask 077
work=
dir=${CHECK_DIR:-/run/check}
export PGSERVICEFILE="$dir/service" PGSERVICE=nano PGCONNECT_TIMEOUT=10
# Stopped from outside: no login data and no process stays behind.
trap 'rm -f "$PGSERVICEFILE" "$dir/input" "$dir/report"' EXIT
trap '[ -z "$work" ] || kill "$work" 2>/dev/null; echo "Pre-upgrade check: not run. It was stopped."; exit 0' INT TERM HUP
export PGOPTIONS='-c default_transaction_read_only=on -c statement_timeout=5000 -c lock_timeout=1000'

# postgres://user:password@host:port/database?sslmode=... with %XX decoded.
# Only settings that say how to connect are taken from the part after "?".
LC_ALL=C awk '
    function hex(c) { return index("0123456789abcdef", tolower(c)) - 1 }
    function plain(s,    out, i, a, b) {
        out = ""
        while ((i = index(s, "%")) > 0) {
            a = hex(substr(s, i + 1, 1)); b = hex(substr(s, i + 2, 1))
            if (length(s) < i + 2 || a < 0 || b < 0) { out = out substr(s, 1, i); s = substr(s, i + 1); continue }
            out = out substr(s, 1, i - 1) sprintf("%c", a * 16 + b); s = substr(s, i + 3)
        }
        return out s
    }
    function put(key, value) {
        value = plain(value)
        if (value ~ /[\r\n]/) exit 1
        if (value != "") print key "=" value
    }
    BEGIN {
        url = ENVIRON["DATABASE_URL"]
        if (!sub(/^postgres(ql)?:\/\//, "", url)) exit 1
        print "[nano]"
        query = ""
        if ((i = index(url, "?")) > 0) { query = substr(url, i + 1); url = substr(url, 1, i - 1) }
        # A password from a Secret can hold "@" or "/" as it is: the last "@" counts.
        login = ""
        for (i = length(url); i > 0; i--) if (substr(url, i, 1) == "@") { login = substr(url, 1, i - 1); url = substr(url, i + 1); break }
        if ((i = index(login, ":")) > 0) { put("password", substr(login, i + 1)); login = substr(login, 1, i - 1) }
        put("user", login)
        if ((i = index(url, "/")) > 0) { put("dbname", substr(url, i + 1)); url = substr(url, 1, i - 1) }
        if (match(url, /:[0-9]+$/)) { put("port", substr(url, RSTART + 1)); url = substr(url, 1, RSTART - 1) }
        gsub(/[][]/, "", url)
        put("host", url)
        n = split(query, part, "&")
        for (i = 1; i <= n; i++) {
            eq = index(part[i], "="); key = substr(part[i], 1, eq - 1)
            if (key == "ssl-mode") key = "sslmode"
            if (key == "ssl-root-cert" || key == "ssl-ca") key = "sslrootcert"
            if (key == "ssl-cert") key = "sslcert"
            if (key == "ssl-key") key = "sslkey"
            if (key ~ /^(host|port|user|password|dbname|sslmode|sslrootcert|sslcert|sslkey|channel_binding|target_session_attrs)$/) put(key, substr(part[i], eq + 1))
        }
    }' >"$PGSERVICEFILE" 2>/dev/null || rm -f "$PGSERVICEFILE"
unset DATABASE_URL POSTGRES_PASSWORD POSTGRES_DICT_PASSWORD

# In the background, because a shell handles a signal only between commands.
status=1
if [ -s "$PGSERVICEFILE" ]; then
    {
        printf '\\set %s %s\n' "$@"
        printf '%s\n' "\\set details_hint 'set preUpgradeCheck.details=true to list them'"
        cat "${0%/*}/check.sql"
    } >"$dir/input" && timeout 85 psql -X -q <"$dir/input" >"$dir/report" 2>/dev/null &
    work=$!
    wait "$work"
    status=$?
fi
if [ -s "$dir/report" ]; then
    [ "$status" = 0 ] || echo "Pre-upgrade check: INCOMPLETE. The time limit or an error stopped it, and the report below is cut off."
    cat "$dir/report"
else echo "Pre-upgrade check: not run. The database did not answer in time, or it refused the read-only session, so nothing could be checked."; fi
exit 0
