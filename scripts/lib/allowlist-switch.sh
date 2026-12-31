#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# NAN-6347: is the IP allowlist switched off by NANO_IP_ALLOWLIST_DISABLED?
#
# Up to v2.7.6 no Compose file passed the setting on, so a line in .env did
# nothing. Now it works, and a line that somebody forgot would switch the
# allowlist off without a word. install.sh, scripts/nano restart and
# scripts/nano upgrade (which also sends this file to the other servers over
# SSH) warn about it. They never change .env.

# nano_ip_allowlist_off ENV_FILE
#   0  this .env switches the allowlist off
#   1  it does not
#   2  could not tell: no readable file, or the value refers to another variable
# Reads the file as Compose does (the last line wins, "export", quotes, comments)
# and the value as nano does: "true" in any case, or "1". Known limit: a line
# inside a multi-line quoted value of another variable counts too, so that can
# give a warning too many.
nano_ip_allowlist_off() {
    local value
    [[ -r "$1" && ! -d "$1" ]] || return 2
    value=$(LC_ALL=C awk -v k=NANO_IP_ALLOWLIST_DISABLED -v sq="'" '
        NR == 1 { sub(/^\357\273\277/, "") }
        { sub(/\r$/, ""); sub(/^[ \t]*(export[ \t]+)?/, "") }
        index($0, k) == 1 && substr($0, length(k) + 1) ~ /^[ \t]*[=:]/ {
            v = substr($0, length(k) + 1); sub(/^[ \t]*[=:][ \t]*/, "", v)
            q = substr(v, 1, 1)
            if ((q == "\"" || q == sq) && (end = index(substr(v, 2), q))) v = substr(v, 2, end - 1)
            else { sub(/(^| +)#.*$/, "", v); sub(/[ \t]+$/, "", v) }
            if (q != sq && index(v, "$")) v = "$"
        }
        END { print "=" tolower(v) }' "$1" 2>/dev/null) || return 2
    case "$value" in
        =true | =1) return 0 ;;
        '=$' | '') return 2 ;;
        *) return 1 ;;
    esac
}

# nano_ip_allowlist_warning CODE: the sentence for .env, for code 0 or 2 above.
nano_ip_allowlist_warning() {
    if [[ "$1" == 0 ]]; then
        printf '%s' "The IP allowlist is OFF, because .env has NANO_IP_ALLOWLIST_DISABLED set. Any address can reach nano. To turn the allowlist on, remove that line from .env and run scripts/nano restart. (Up to v2.7.6, Docker Compose ignored this line. This version does not.)"
    else
        printf '%s' "Could not check if NANO_IP_ALLOWLIST_DISABLED in .env switches the IP allowlist off: .env cannot be read, or the value refers to another variable. Look at that line yourself. While the allowlist is off, any address can reach nano."
    fi
}

# nano_ip_allowlist_notice ENV_FILE: what to say before Compose runs from this
# shell; nothing when the allowlist stays on. In Compose a variable of the shell
# wins over .env, also an empty one.
nano_ip_allowlist_notice() {
    local code=0
    nano_ip_allowlist_off "$1" || code=$?
    if [[ -z "${NANO_IP_ALLOWLIST_DISABLED+x}" ]]; then
        if [[ $code != 1 ]]; then nano_ip_allowlist_warning "$code"; fi
        return 0
    fi
    case "$NANO_IP_ALLOWLIST_DISABLED" in
        [Tt][Rr][Uu][Ee] | 1)
            printf '%s' "The IP allowlist is OFF, because NANO_IP_ALLOWLIST_DISABLED is set in your shell. Any address can reach nano. To turn the allowlist on, run \"unset NANO_IP_ALLOWLIST_DISABLED\" and then scripts/nano restart."
            if [[ $code == 0 ]]; then printf '%s' " Remove the line from .env first: it switches the allowlist off too."; fi
            if [[ $code == 2 ]]; then printf ' %s' "$(nano_ip_allowlist_warning 2)"; fi ;;
        *)
            if [[ $code == 0 ]]; then
                printf '%s' "The IP allowlist stays on in this run, because NANO_IP_ALLOWLIST_DISABLED in your shell wins over .env. But .env switches it OFF: the next restart without that shell variable lets any address reach nano. Remove the line from .env."
            elif [[ $code == 2 ]]; then nano_ip_allowlist_warning 2; fi ;;
    esac
}
