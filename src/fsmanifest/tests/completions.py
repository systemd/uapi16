#!/usr/bin/python3 -I
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Tests the completion of fsmanifest for a shell, in that shell:
#
#   completions.py SHELL FSMANIFEST
#
# SHELL is bash, zsh or fish, and FSMANIFEST the fsmanifest whose names of
# features the completion offers. bash and zsh run in a terminal of their
# own, where a key puts all the matches of the word in front of the cursor
# into the line, and another key writes the line to a file. The completion
# writes its standard error to a second terminal there. fish lists the
# matches itself, with complete -C. Each test compares the matches of a
# command line with those it expects, in a directory with directories and
# a file in it, one with a space in its name. A test fails as well if the
# completion writes to standard error or makes a file.

import os
import pty
import select
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

COMPLETIONS = Path(__file__).resolve().parent.parent / "completions"
# How long a shell may take to complete a command line, or to exit.
TIMEOUT = 10
# An fsmanifest whose --features=help lists a name with the mark of a
# default feature, and names a shell would expand: a pattern that matches
# files of the directory, and a command substitution that makes a file.
STUB = """#!/bin/sh
printf '%s\\n' 'mode (default)' 'tre*' '$(touch${IFS}EXPANDED)' '' 'no name'
"""
STUB_NAMES = {"mode", "tre*", "$(touch${IFS}EXPANDED)"}


def feature_names(fsmanifest):
    """The names of the features as fsmanifest generate --features=help
    lists them: the first word of each line up to the first empty one."""
    listed = subprocess.run(
        [fsmanifest, "generate", "--features=help"], capture_output=True, text=True, check=True
    )
    names = []
    for line in listed.stdout.splitlines():
        if not line:
            break
        names.append(line.split()[0])
    return names


def tests(names, stub, missing):
    """The command lines that are completed, each with its matches: with
    the fsmanifest that is tested, with stub, an fsmanifest that lists
    STUB_NAMES, and with missing, one that isn't there."""
    files = {"tree", "other", "my dir", "tree.manifest"}
    directories = {"tree", "other", "my dir"}
    lists = set(names) | {"default", "none"}
    keywords = {"default", "none", "help"}
    signing = {"--private-key", "--certificate"}
    return [
        ("fsmanifest ", {"generate", "check", "sign"}),
        ("fsmanifest -", {"-h", "--help", "--version"}),
        (
            "fsmanifest generate --",
            {"--features", "--cross-mounts", "--graceful", "--only-available-features", "--help"} | signing,
        ),
        ("fsmanifest check -", {"-h", "--help", "--verify"}),
        ("fsmanifest sign -", {"-h", "--help"} | signing),
        ("fsmanifest generate ", directories),
        ("fsmanifest generate my", {"my dir"}),
        ("fsmanifest generate tree ", files),
        ("fsmanifest generate my\\ dir ", files),
        ("fsmanifest generate tree tree.manifest t", set()),
        ("fsmanifest generate -- -tree ", files),
        ("fsmanifest generate --features mtime ", directories),
        ("fsmanifest generate --graceful tree ", files),
        ("fsmanifest generate tree --cross-mounts ", files),
        ("fsmanifest check ", files),
        ("fsmanifest check tree.manifest t", set()),
        ("fsmanifest generate --features=", lists | {"help"}),
        ("fsmanifest generate --features=mt", {"mtime"}),
        ("fsmanifest generate --features=default,user-x", {"default,user-xattr"}),
        (
            "fsmanifest generate --features=default,mtime,",
            {"default,mtime," + name for name in lists - {"default", "mtime"}},
        ),
        ("fsmanifest generate --features mt", {"mtime"}),
        (f"{stub} generate --features=", STUB_NAMES | keywords),
        (f"{stub} generate --features ", STUB_NAMES | keywords),
        (f"{missing} generate --features=", keywords),
        # The options that take a file, and the arguments behind them.
        ("fsmanifest generate --private-key ", files),
        ("fsmanifest generate --private-key=tr", {"tree", "tree.manifest"}),
        ("fsmanifest generate --certificate t", {"tree", "tree.manifest"}),
        ("fsmanifest generate --private-key k --certificate c ", directories),
        ("fsmanifest generate --certificate c --private-key=k tree ", files),
        ("fsmanifest check --verify ", files),
        ("fsmanifest check --verify=tr", {"tree", "tree.manifest"}),
        ("fsmanifest check --verify c ", files),
        ("fsmanifest check --verify c --verify=d tree.manifest t", set()),
        ("fsmanifest sign ", files),
        ("fsmanifest sign --private-key k tree.manifest ", files),
        ("fsmanifest sign --private-key k --certificate c t", {"tree", "tree.manifest"}),
        ("fsmanifest sign a b t", set()),
    ]


def split(line):
    """The words in front of the last word of line, as a shell splits them,
    and the last word, which is empty behind a space."""
    words = shlex.split(line)
    if line.endswith(" "):
        return words, ""
    return words[:-1], words[-1]


def matches(line, completed):
    """The matches of the last word of line among the words completed:
    without the comma zsh puts behind a feature, without the slash behind a
    directory, without the option and its = in front of a value, such as
    --features= in front of a list, and without the = behind an option."""
    _, word = split(line)
    option = word[: word.index("=") + 1] if word.startswith("--") and "=" in word else None
    found = set()
    for match in completed:
        match = match.rstrip(",/")
        if option:
            match = match.removeprefix(option)
        else:
            match = match.removesuffix("=")
        found.add(match)
    return found


class Terminal:
    """bash or zsh in a terminal of its own."""

    # The keys the setup below binds: put all the matches into the line,
    # write the line to the file $COMPLETED, and remove the line.
    INSERT_ALL = b"\x18a"
    WRITE_LINE = b"\x18p"
    KILL_LINE = b"\x15"

    # The options of each shell, and its setup. The completion writes its
    # standard error to the terminal $ERRORS.
    SETUP = {
        "bash": (
            ["--norc", "--noprofile", "-i"],
            "PS1=\n"
            "bind 'set enable-bracketed-paste off'\n"
            "bind 'set bell-style none'\n"
            'source "$COMPLETIONS/fsmanifest.bash"\n'
            '_fsmanifest_test() { _fsmanifest "$@" 2> "$ERRORS"; }\n'
            "complete -F _fsmanifest_test fsmanifest\n"
            "bind '\"\\C-xa\": insert-completions'\n"
            "bind -x '\"\\C-xp\": printf \"%s\\n\" \"$READLINE_LINE\" >> \"$COMPLETED\"'\n",
        ),
        "zsh": (
            ["-f", "-i"],
            "PS1=\n"
            "unsetopt beep\n"
            "bindkey -e\n"
            "fpath=($COMPLETIONS $fpath)\n"
            "autoload -Uz compinit && compinit -u -D\n"
            '_fsmanifest_test() { _fsmanifest "$@" 2> $ERRORS }\n'
            "compdef _fsmanifest_test fsmanifest\n"
            "zle -C all-matches complete-word _generic\n"
            "zstyle ':completion:all-matches::::' completer _all_matches _complete\n"
            "zstyle ':completion:all-matches:*' insert true\n"
            "bindkey '^Xa' all-matches\n"
            "write-line() { print -r -- $BUFFER >> $COMPLETED }\n"
            "zle -N write-line\n"
            "bindkey '^Xp' write-line\n",
        ),
    }

    def __init__(self, shell, program, env, work):
        options, setup = Terminal.SETUP[shell]
        self.lines = work.parent / "lines"
        self.lines.touch()
        self.written = 0
        # The terminal of the standard error of the completion. Its other
        # end stays open here, so that what was written to it stays there
        # to be read.
        self.errors, self.errors_terminal = os.openpty()
        env = env | {
            "COMPLETED": str(self.lines),
            "COMPLETIONS": str(COMPLETIONS),
            "ERRORS": os.ttyname(self.errors_terminal),
        }
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                os.chdir(work)
                os.execve(program, [shell, *options], env)
            finally:
                os._exit(127)
        self.type(setup.encode())

    def read(self, seconds):
        """Reads what the shell writes to the terminal for so many seconds,
        or until it exits, so that the shell never waits for the terminal.
        Returns whether the shell is still there."""
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            ready, _, _ = select.select([self.fd], [], [], left)
            try:
                if ready and not os.read(self.fd, 65536):
                    return False
            except OSError:
                return False
        return True

    def type(self, keys):
        os.write(self.fd, keys)
        self.read(0.1)

    def complete(self, line):
        """The words the shell puts in place of the last word of line, and
        what the completion wrote to its standard error."""
        self.type(line.encode() + Terminal.INSERT_ALL + Terminal.WRITE_LINE)
        end = time.monotonic() + TIMEOUT
        while len(written := self.lines.read_text().splitlines()) == self.written:
            if time.monotonic() > end:
                raise TimeoutError(f"the shell wrote no line for {line!r}")
            self.read(0.05)
        self.written = len(written)
        self.type(Terminal.KILL_LINE)
        errors = b""
        while select.select([self.errors], [], [], 0)[0]:
            errors += os.read(self.errors, 65536)
        # A line that is the same has no matches.
        if written[-1] == line:
            return [], errors.decode(errors="replace")
        front, _ = split(line)
        return shlex.split(written[-1])[len(front) :], errors.decode(errors="replace")

    def close(self):
        os.write(self.fd, b"exit\n")
        if self.read(TIMEOUT):
            os.kill(self.pid, signal.SIGKILL)
        os.close(self.fd)
        os.waitpid(self.pid, 0)
        os.close(self.errors)
        os.close(self.errors_terminal)


class Fish:
    """fish, which lists the matches of a command line with complete -C."""

    def __init__(self, env, work):
        self.env = env
        self.work = work

    def complete(self, line):
        """The matches of the last word of line, and what fish wrote to its
        standard error."""
        script = f'source "{COMPLETIONS}/fsmanifest.fish"; complete -C "$argv[1]"'
        listed = subprocess.run(
            ["fish", "--no-config", "-c", script, line],
            env=self.env,
            cwd=self.work,
            capture_output=True,
            text=True,
            timeout=TIMEOUT,
            check=True,
        )
        return [match.split("\t")[0] for match in listed.stdout.splitlines()], listed.stderr

    def close(self):
        pass


def main():
    shell, fsmanifest = sys.argv[1:]
    fsmanifest = Path(fsmanifest).resolve()
    failed = 0
    with tempfile.TemporaryDirectory() as home:
        home = Path(home)
        work = home / "work"
        for directory in ("tree", "other", "my dir"):
            (work / directory).mkdir(parents=True)
        (work / "tree.manifest").touch()
        stub = home / "stub/fsmanifest"
        stub.parent.mkdir()
        stub.write_text(STUB)
        stub.chmod(0o755)
        missing = home / "missing/fsmanifest"
        # The shells run nothing of the user's, and find the fsmanifest
        # that is tested first.
        env = {
            "PATH": f"{fsmanifest.parent}:/usr/bin:/bin",
            "HOME": str(home),
            "TERM": "dumb",
            "LC_ALL": "C.UTF-8",
        }
        program = shutil.which(shell, path=env["PATH"])
        if program is None:
            sys.exit(f"{shell} is missing")
        if shell == "fish":
            completion = Fish(env, work)
        else:
            completion = Terminal(shell, program, env, work)
        try:
            for line, expected in tests(feature_names(fsmanifest), stub, missing):
                before = set(work.iterdir())
                completed, errors = completion.complete(line)
                found = matches(line, completed)
                made = sorted(path.name for path in set(work.iterdir()) - before)
                if found == expected and not errors and not made:
                    print(f"ok {shell}: {line!r}")
                    continue
                failed += 1
                print(f"FAIL {shell}: {line!r}")
                if found != expected:
                    print(f"  missing: {sorted(expected - found)}")
                    print(f"  not expected: {sorted(found - expected)}")
                if errors:
                    print(f"  standard error: {errors!r}")
                if made:
                    print(f"  made: {made}")
        finally:
            completion.close()
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
