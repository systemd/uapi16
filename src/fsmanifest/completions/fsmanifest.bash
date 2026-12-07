# SPDX-License-Identifier: LGPL-2.1-or-later
#
# The completion of fsmanifest for bash: its commands and their options,
# a directory and a file for the arguments of a command, the names of the
# features after --features, and a file after an option that takes one.
# The names come from fsmanifest generate --features=help.

# Prints the names --features takes, one on each line: the first word of
# each line of fsmanifest generate --features=help up to the first empty
# line, which is the name of a feature, and default and none. $1 is the
# fsmanifest that runs.
_fsmanifest_features() {
	local line
	while IFS= read -r line && [[ -n $line ]]; do
		printf '%s\n' "${line%%[[:space:]]*}"
	done < <("$1" generate --features=help 2> /dev/null)
	printf '%s\n' default none
}

_fsmanifest() {
	local cur line=$COMP_LINE at=0 space i
	local -a words
	# The words of the command line up to the one being completed. bash
	# splits a word at the characters of COMP_WORDBREAKS as well, so the
	# parts of a word that no space separates are joined again: then
	# --features=LIST is one word, and so is a path with a = or : in it.
	for ((i = 0; i <= COMP_CWORD; i++)); do
		space=${line:at}
		space=${space%%[![:space:]]*}
		if ((i > 0)) && [[ -z $space ]]; then
			words[${#words[@]} - 1]+=${COMP_WORDS[i]}
		else
			words+=("${COMP_WORDS[i]}")
		fi
		at=$((at + ${#space} + ${#COMP_WORDS[i]}))
	done
	cur=${words[${#words[@]} - 1]}

	if ((${#words[@]} == 2)); then
		if [[ $cur == -* ]]; then
			COMPREPLY=($(compgen -W '-h --help --version' -- "$cur"))
		else
			COMPREPLY=($(compgen -W 'generate check sign' -- "$cur"))
		fi
		return
	fi

	# The options of the command. Those that take a value end in a =.
	local options values signing='--private-key= --certificate='
	case ${words[1]} in
	generate) options="--features= --cross-mounts --graceful --only-available-features $signing -h --help" ;;
	check) options='--verify= -h --help' ;;
	sign) options="$signing -h --help" ;;
	*) return ;;
	esac
	values=" $options "

	# How many arguments come before the word being completed, and whether
	# a -- came, after which every word is an argument. An option that takes
	# a value takes the word behind it, unless its value is behind a =.
	local args=0 dashes=0 option list
	for ((i = 2; i < ${#words[@]} - 1; i++)); do
		if ((dashes)); then
			((args++))
			continue
		fi
		case ${words[i]} in
		--) dashes=1 ;;
		-?*)
			if [[ $values == *" ${words[i]}= "* ]]; then
				option=${words[i]}
				((i++))
			fi
			;;
		*) ((args++)) ;;
		esac
	done
	if ((i == ${#words[@]})); then
		# The word being completed is the value of the option in front of
		# it.
		:
	elif ((!dashes)) && [[ $cur == --*=* && $values == *" ${cur%%=*}= "* ]]; then
		option=${cur%%=*}
	else
		option=
	fi
	if [[ $option == --features ]]; then
		list=${cur#--features=}
	fi

	if [[ -v list ]]; then
		# The names behind the last comma, without those the list has
		# already. help is the whole list or none of it.
		local listed=${list%"${list##*,}"} name
		local -a names
		while IFS= read -r name; do
			[[ ,$listed == *,"$name",* ]] || names+=("$name")
		done < <(_fsmanifest_features "$1")
		[[ -n $listed ]] || names+=(help)
		# bash replaces only $2, the part of the word behind the last
		# character of COMP_WORDBREAKS in it. So what comes in front of $2
		# goes from each list.
		local front=${cur%"$list"}$listed
		front=${front#"${cur%"$2"}"}
		# compgen -W would expand the names, so they are matched as they
		# are.
		COMPREPLY=()
		for name in "${names[@]}"; do
			[[ $name == "${list##*,}"* ]] && COMPREPLY+=("$front$name")
		done
		compopt -o nospace
	elif [[ -n $option ]]; then
		# A file, whose name readline completes as it does for a command
		# without a completion.
		compopt -o default
		COMPREPLY=()
	elif ((!dashes)) && [[ $cur == -* ]]; then
		COMPREPLY=($(compgen -W "$options" -- "$cur"))
		[[ ${COMPREPLY[*]} == *= ]] && compopt -o nospace
	else
		# DIR and MANIFEST, whose names readline completes as it does for
		# a command without a completion.
		case ${words[1]}:$args in
		generate:0) compopt -o dirnames ;;
		generate:1 | check:0 | sign:0 | sign:1) compopt -o default ;;
		esac
	fi
}

complete -F _fsmanifest fsmanifest
