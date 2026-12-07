# SPDX-License-Identifier: LGPL-2.1-or-later
#
# The completion of fsmanifest for fish: its commands and their options, a
# directory and a file for the arguments of a command, the names of the
# features after --features, and a file after an option that takes one.
# The names come from fsmanifest generate --features=help.

# Prints the words of the command line in front of the one being
# completed. commandline has -x for them since fish 4, and -o before.
function __fsmanifest_words
    commandline -xpc 2>/dev/null
    or commandline -opc
end

# Succeeds if the word being completed is the command.
function __fsmanifest_command_next
    test (count (__fsmanifest_words)) -eq 1
end

# Succeeds if the command is $argv[1].
function __fsmanifest_command
    set -l words (__fsmanifest_words)
    test "$words[2]" = "$argv[1]"
end

# Succeeds if the word being completed is argument $argv[2] of the command
# $argv[1], counting from 1. Options don't count, and one that takes a
# value takes the word behind it unless its value is behind a =. After a
# -- every word is an argument.
function __fsmanifest_argument
    set -l words (__fsmanifest_words)
    test "$words[2]" = "$argv[1]"; or return
    set -e words[1..2]
    set -l args 0
    set -l dashes 0
    set -l list 0
    for word in $words
        if test $list = 1
            set list 0
        else if test $dashes = 1
            set args (math $args + 1)
        else
            switch "$argv[1]:$word"
                case '*:--'
                    set dashes 1
                case 'generate:--features' 'check:--verify' 'generate:--private-key' 'generate:--certificate' \
                        'sign:--private-key' 'sign:--certificate'
                    set list 1
                # A - alone is an argument, the standard input or output.
                # fish 4 has no ? that matches any character.
                case '*:-'
                    set args (math $args + 1)
                case '*:-*'
                case '*'
                    set args (math $args + 1)
            end
        end
    end
    test $list = 0; and test (math $args + 1) = "$argv[2]"
end

# Prints the lists --features takes that start as the one being completed
# does: a name behind its last comma, which it doesn't have already. A name
# is the first word of each line of fsmanifest generate --features=help up
# to the first empty line, which is the name of a feature, or default or
# none. help is the whole list or none of it. Each list has an empty
# description behind a tab, which takes the place of the one of
# --features.
function __fsmanifest_features
    set -l list (commandline -ct | string replace -r -- '^--features=' '')
    set -l listed (string replace -r -- '[^,]*$' '' "$list")
    set -l have (string split -n , -- "$listed")
    set -l fsmanifest (__fsmanifest_words)[1]
    set -l names
    # fish says itself that a command isn't there, past 2>/dev/null.
    if command -q -- $fsmanifest
        for line in ($fsmanifest generate --features=help 2>/dev/null)
            test -n "$line"; or break
            set -a names (string replace -r -- '\s.*' '' "$line")
        end
    end
    for name in $names default none
        contains -- $name $have; or printf '%s\t\n' "$listed$name"
    end
    test -n "$listed"; or printf '%s\t\n' help
end

complete -c fsmanifest -f

complete -c fsmanifest -n __fsmanifest_command_next -a generate -d 'Write the manifest of a directory and everything below it'
complete -c fsmanifest -n __fsmanifest_command_next -a check -d 'Check a manifest'
complete -c fsmanifest -n __fsmanifest_command_next -a sign -d 'Add signatures to a manifest'
complete -c fsmanifest -n __fsmanifest_command_next -s h -l help -d 'Show this help'
complete -c fsmanifest -n __fsmanifest_command_next -l version -d 'Show the version of fsmanifest'

complete -c fsmanifest -n '__fsmanifest_command generate' -l features -x -a '(__fsmanifest_features)' -d 'Record the features of LIST'
complete -c fsmanifest -n '__fsmanifest_command generate' -l cross-mounts -d 'Walk into mount points'
complete -c fsmanifest -n '__fsmanifest_command generate' -l graceful -d "Leave out files that a manifest can't hold or that may not be read"
complete -c fsmanifest -n '__fsmanifest_command generate' -l only-available-features -d 'Record only the features that the file systems provide'
for command in generate sign
    complete -c fsmanifest -n "__fsmanifest_command $command" -l private-key -r -F -d 'Sign with the private key in the PEM file PATH'
    complete -c fsmanifest -n "__fsmanifest_command $command" -l certificate -r -F -d 'The certificate of the key of --private-key in the same place'
end
complete -c fsmanifest -n '__fsmanifest_command generate' -s h -l help -d 'Show this help'
complete -c fsmanifest -n '__fsmanifest_argument generate 1' -a '(__fish_complete_directories)'
complete -c fsmanifest -n '__fsmanifest_argument generate 2' -F

complete -c fsmanifest -n '__fsmanifest_command check' -l verify -r -F -d 'Verify the signatures against the keys in FILE'
complete -c fsmanifest -n '__fsmanifest_command check' -s h -l help -d 'Show this help'
complete -c fsmanifest -n '__fsmanifest_argument check 1' -F

complete -c fsmanifest -n '__fsmanifest_command sign' -s h -l help -d 'Show this help'
complete -c fsmanifest -n '__fsmanifest_argument sign 1' -F
complete -c fsmanifest -n '__fsmanifest_argument sign 2' -F
