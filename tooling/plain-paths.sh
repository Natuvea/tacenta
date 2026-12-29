# Sourced, from the top of the repository, by the scripts that build what
# other people install. The compiler writes the path of each source file into
# what it builds, and those paths begin with the builder's home folder and so
# name whoever built it. Here they begin with /home, /cargo and /src instead.
#
#   . tooling/plain-paths.sh            before the build
#   refuse_home_paths <file>...         after it, on what was built
#
# It also fixes where cargo builds: those scripts take the libraries from
# target/, and with another folder set they would take old ones left there.
export CARGO_TARGET_DIR="$PWD/target"
RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$HOME=/home"
RUSTFLAGS="$RUSTFLAGS --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
RUSTFLAGS="$RUSTFLAGS --remap-path-prefix=$PWD=/src"
export RUSTFLAGS

refuse_home_paths() {
  local file
  for file in "$@"; do
    [ -f "$file" ] || { echo "plain-paths: no file $file" >&2; return 1; }
    if grep -aqF "$HOME/" "$file"; then
      echo "plain-paths: $file names the home folder of whoever built it" >&2
      return 1
    fi
  done
}
