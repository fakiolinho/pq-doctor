#!/bin/sh
# Write the shell completions and the man page that ship with every release
# archive and package, from a built pq-doctor binary:
#
#   scripts/shell_files.sh target/release/pq-doctor out
#
#   out/completions/pq-doctor.bash   bash
#   out/completions/pq-doctor.zsh    zsh (installed as _pq-doctor)
#   out/completions/pq-doctor.fish   fish
#   out/completions/pq-doctor.ps1    PowerShell
#   out/man/pq-doctor.1              man page (roff)
#
# The release workflow and CI both run this; it fails if any file comes out
# empty or misses a command.
set -eu

bin=${1:?usage: shell_files.sh <pq-doctor binary> <out dir>}
out=${2:?usage: shell_files.sh <pq-doctor binary> <out dir>}

mkdir -p "$out/completions" "$out/man"
"$bin" completions bash > "$out/completions/pq-doctor.bash"
"$bin" completions zsh > "$out/completions/pq-doctor.zsh"
"$bin" completions fish > "$out/completions/pq-doctor.fish"
"$bin" completions powershell > "$out/completions/pq-doctor.ps1"
"$bin" man > "$out/man/pq-doctor.1"

for f in "$out"/completions/pq-doctor.bash "$out"/completions/pq-doctor.zsh \
    "$out"/completions/pq-doctor.fish "$out"/completions/pq-doctor.ps1 "$out"/man/pq-doctor.1; do
    for word in scan probe heal pcap app http; do
        grep -q "$word" "$f" || { echo "shell_files.sh: $f does not mention '$word'" >&2; exit 1; }
    done
done
bash -n "$out/completions/pq-doctor.bash"
echo "wrote $out/completions/pq-doctor.{bash,zsh,fish,ps1} and $out/man/pq-doctor.1"
