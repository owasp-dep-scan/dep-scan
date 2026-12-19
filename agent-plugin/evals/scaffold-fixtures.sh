#!/bin/sh
# Sourced by a case's scaffold.sh with the names of the test/data entries the
# case reads. `claude plugin eval --scaffold` runs the script as the user, with
# the run's empty workspace as the working directory. The run's shell tools are
# sandboxed to that workspace and the system directories, so two things are
# staged there:
#
#   1. the recorded scans, copied from this repository (found from the
#      script's own location, agent-plugin/evals/<case>/), and
#   2. a `depscan` the sandbox can run: the site-packages of a virtual
#      environment, cloned into the workspace, and a bin/depscan that starts
#      it with the interpreter the environment was built from. The
#      environment is $DEPSCAN_EVAL_VENV when the scaffold sees it, else the
#      one the `depscan` on PATH belongs to, else
#      ~/.local/share/depscan-eval-venv.
#
# The run's PATH is the caller's and cannot name the workspace, so the case
# prompts say to start it as ./bin/depscan. Build the environment from a
# system Python, for example
#   UV_PROJECT_ENVIRONMENT=~/.local/share/depscan-eval-venv \
#     uv sync --python /opt/homebrew/bin/python3 --all-extras --all-packages \
#     --no-editable --no-dev
# because a managed interpreter in the user's home is not readable from the
# sandbox. The script stops with an error when no environment is found, so a
# case never runs without a depscan.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)

mkdir -p test/data
for name in "$@"; do
  cp -R "$repo/test/data/$name" "test/data/$name"
done

venv=${DEPSCAN_EVAL_VENV:-}
if [ -z "$venv" ]; then
  tool=$(command -v depscan 2>/dev/null || true)
  [ -n "$tool" ] && venv=$(cd "$(dirname "$tool")/.." && pwd)
fi
# The run gives the scaffold a throwaway HOME, so ask for the account's own.
[ -n "$venv" ] || venv=$(eval echo "~$(id -un)")/.local/share/depscan-eval-venv
if [ ! -f "$venv/pyvenv.cfg" ]; then
  echo "scaffold-fixtures: no virtual environment with depscan at $venv (see the comment at the top of this file)" >&2
  exit 1
fi
# A Windows environment keeps its packages in Lib/ and names the interpreter
# python.exe; elsewhere they sit in lib/pythonX.Y/ next to python3.
if [ -d "$venv/Lib/site-packages" ]; then
  site="$venv/Lib/site-packages"
  python=python
else
  site=$(ls -d "$venv"/lib/python*/site-packages | head -1)
  python=python3
fi
home=$(sed -n 's/^home *= *//p' "$venv/pyvenv.cfg" | tr -d '\r')
mkdir -p bin
# An APFS clone (macOS), a reflink copy (Linux) or a plain copy.
cp -cR "$site" .depscan-site 2>/dev/null || cp -R --reflink=auto "$site" .depscan-site 2>/dev/null || cp -R "$site" .depscan-site
cat > bin/depscan <<EOF
#!/bin/sh
PYTHONPATH="\$(cd "\$(dirname "\$0")/.." && pwd)/.depscan-site\${PYTHONPATH:+:\$PYTHONPATH}" \\
exec "$home/$python" -c 'import sys; from depscan.cli import main; sys.argv[0] = "depscan"; sys.exit(main())' "\$@"
EOF
chmod +x bin/depscan
