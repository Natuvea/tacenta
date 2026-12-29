#!/usr/bin/env bash
# Hold the wired-gates check to a passing control and to each way a gate script
# can sit in tooling/ without a workflow step behind it.
#
#   bash tooling/tests/run-check-gates-wired-cases.sh
#
# First the real tree, which must pass, and the same tree with the step that
# runs tooling/check-vectors.py taken out, or either phone app's tests, which
# must be refused. Then a small
# scratch tree, one change at a time: a gate no step names, one named only in a
# comment or in a step's `name:`, one whose step is allowed to fail or switched
# off (at step or job level), one whose failure is swallowed, one in a shell
# that goes on after a failure, one that Gradle is
# told to leave out, one whose name is only a prefix of a wired one,
# an excuse that has gone stale either way, an excuse with no reason, a script
# excused twice, a missing excuse list, a missing workflow directory, an
# unparseable workflow, and a machine without PyYAML.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

refusals=0
expect_fail() {
  local dir="$1" expect="$2" out rc
  shift 2
  set +e
  out="$(env "$@" bash "$dir/tooling/check-gates-wired.sh" 2>&1)"
  rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    echo "WRONG  $(basename "$dir"): expected refusal ($expect), was accepted" >&2
    return 1
  fi
  if ! grep -qF -- "$expect" <<<"$out"; then
    echo "WRONG  $(basename "$dir"): refused, but not for '$expect':" >&2
    printf '  %s\n' "$out" >&2
    return 1
  fi
  refusals=$((refusals + 1))
}

# The real tree.
bash "$root/tooling/check-gates-wired.sh" >/dev/null

# The real gates, excuse list and workflows, with one step at a time in
# ci.yml replaced by a no-op.
real="$work/real-without-the-vector-step"
mkdir -p "$real/tooling" "$real/.github/workflows"
for f in "$root"/tooling/check-* "$root"/tooling/run-*demo* "$root"/tooling/tests "$root/tooling/gates-excused.txt"; do
  [ -e "$f" ] || continue
  cp -R "$f" "$real/tooling/"
done
mkdir -p "$real/apps/ios" "$real/apps/android/app/src/test"
cp "$root/apps/ios/test.sh" "$real/apps/ios/"
# without <what a step names> <what is refused>: that step's command, once in
# the real workflow, taken out alone. Not one that is excused here: the public
# repository's workflow does not build the apps.
without() {
  if grep -qF "$2 " "$real/tooling/gates-excused.txt"; then return; fi
  cp "$root"/.github/workflows/*.yml "$real/.github/workflows/"
  bash "$real/tooling/check-gates-wired.sh" >/dev/null
  python3 - "$real/.github/workflows/ci.yml" "$1" <<'PY'
import pathlib, sys
path, needle = pathlib.Path(sys.argv[1]), sys.argv[2]
text = path.read_text()
assert text.count(needle) == 1, "the real ci.yml does not have %r exactly once" % needle
path.write_text(text.replace(needle, "true"))
PY
  expect_fail "$real" "$2 is not run by any workflow step"
}
without 'python3 tooling/check-vectors.py' tooling/check-vectors.py
without 'bash apps/ios/test.sh' apps/ios/test.sh
without ':app:testDebugUnitTest' :app:testDebugUnitTest

# A scratch tree: two gates, a demo, a runner, and the two excused scripts, all
# wired by one workflow.
make_tree() {
  local dir="$work/$1"
  mkdir -p "$dir/tooling/tests" "$dir/.github/workflows"
  cp "$root/tooling/check-gates-wired.sh" "$dir/tooling/"
  for f in check-a.sh check-b.py run-a-demo.sh check-docs-match.sh check-surface-bindings.sh tests/run-check-a-cases.sh; do
    : > "$dir/tooling/$f"
  done
  cat > "$dir/tooling/gates-excused.txt" <<'TXT'
# A comment, then the two excused scripts.

tooling/check-docs-match.sh  needs a sibling checkout
tooling/check-surface-bindings.sh  needs generated bindings
TXT
  cat > "$dir/.github/workflows/ci.yml" <<'YAML'
name: ci
on: push
jobs:
  checks:
    runs-on: ubuntu-latest
    steps:
      - run: bash tooling/check-gates-wired.sh
      - run: bash ./tooling/check-a.sh
      - run: python3 tooling/check-b.py
      - run: sh tooling/run-a-demo.sh
      - run: bash tooling/tests/run-check-a-cases.sh
YAML
}
workflow() { echo "$work/$1/.github/workflows/ci.yml"; }

make_tree pass
bash "$work/pass/tooling/check-gates-wired.sh" >/dev/null

make_tree unwired-gate
: > "$work/unwired-gate/tooling/check-c.sh"
expect_fail "$work/unwired-gate" 'tooling/check-c.sh is not run by any workflow step'

make_tree unwired-runner
: > "$work/unwired-runner/tooling/tests/run-check-c-cases.sh"
expect_fail "$work/unwired-runner" 'tooling/tests/run-check-c-cases.sh is not run by any workflow step'

make_tree named-in-a-comment
: > "$work/named-in-a-comment/tooling/check-c.sh"
printf '      # bash tooling/check-c.sh\n' >> "$(workflow named-in-a-comment)"
expect_fail "$work/named-in-a-comment" 'tooling/check-c.sh is not run'

make_tree named-in-a-step-name
: > "$work/named-in-a-step-name/tooling/check-c.sh"
printf '      - name: tooling/check-c.sh\n        run: "true"\n' >> "$(workflow named-in-a-step-name)"
expect_fail "$work/named-in-a-step-name" 'tooling/check-c.sh is not run'

make_tree step-may-fail
: > "$work/step-may-fail/tooling/check-c.sh"
printf '      - run: bash tooling/check-c.sh\n        continue-on-error: true\n' >> "$(workflow step-may-fail)"
expect_fail "$work/step-may-fail" 'tooling/check-c.sh is not run'

n=0
for value in '${{true}}' "\${{ github.event_name == 'push' }}" '"yes"'; do
  n=$((n + 1))
  make_tree "step-may-fail-$n"
  : > "$work/step-may-fail-$n/tooling/check-c.sh"
  printf '      - run: bash tooling/check-c.sh\n        continue-on-error: %s\n' "$value" >> "$(workflow "step-may-fail-$n")"
  expect_fail "$work/step-may-fail-$n" 'tooling/check-c.sh is not run'
done

make_tree step-may-not-fail
: > "$work/step-may-not-fail/tooling/check-c.sh"
printf '      - run: bash tooling/check-c.sh\n        continue-on-error: false\n' >> "$(workflow step-may-not-fail)"
bash "$work/step-may-not-fail/tooling/check-gates-wired.sh" >/dev/null

make_tree step-switched-off
: > "$work/step-switched-off/tooling/check-c.sh"
printf '      - run: bash tooling/check-c.sh\n        if: ${{ false }}\n' >> "$(workflow step-switched-off)"
expect_fail "$work/step-switched-off" 'tooling/check-c.sh is not run'

make_tree step-switched-off-plain
: > "$work/step-switched-off-plain/tooling/check-c.sh"
printf '      - run: bash tooling/check-c.sh\n        if: false\n' >> "$(workflow step-switched-off-plain)"
expect_fail "$work/step-switched-off-plain" 'tooling/check-c.sh is not run'

make_tree job-switched-off
: > "$work/job-switched-off/tooling/check-c.sh"
printf '  other:\n    if: false\n    runs-on: ubuntu-latest\n    steps:\n      - run: bash tooling/check-c.sh\n' >> "$(workflow job-switched-off)"
expect_fail "$work/job-switched-off" 'tooling/check-c.sh is not run'

make_tree job-may-fail
: > "$work/job-may-fail/tooling/check-c.sh"
printf '  other:\n    continue-on-error: true\n    runs-on: ubuntu-latest\n    steps:\n      - run: bash tooling/check-c.sh\n' >> "$(workflow job-may-fail)"
expect_fail "$work/job-may-fail" 'tooling/check-c.sh is not run'

# A step that names the gate, but does not run it or hides that it failed.
swallowed() { # the tree, its run text, the gate
  make_tree "$1"
  mkdir -p "$work/$1/apps/android/app/src/test"
  : > "$work/$1/tooling/check-c.sh"
  local gradle="./gradlew :app:testDebugUnitTest" script="bash tooling/check-c.sh"
  if [ "$3" = tooling/check-c.sh ]; then script=true; else gradle=true; fi
  printf '      - run: %s\n      - run: %s\n      - run: |\n          %b\n' "$gradle" "$script" "$2" >> "$(workflow "$1")"
  expect_fail "$work/$1" "$3 is not run by any workflow step"
}
swallowed or-true 'bash tooling/check-c.sh || true' tooling/check-c.sh
swallowed or-colon 'bash tooling/check-c.sh ||:' tooling/check-c.sh
swallowed or-true-on-the-next-line 'bash tooling/check-c.sh --all \\\n            || true' tooling/check-c.sh
swallowed or-a-word 'bash tooling/check-c.sh || echo failed' tooling/check-c.sh
swallowed comment-in-a-run-block '# bash tooling/check-c.sh\n          true' tooling/check-c.sh
swallowed gradle-task-left-out './gradlew build -x :app:testDebugUnitTest' :app:testDebugUnitTest
swallowed gradle-task-or-true './gradlew :app:testDebugUnitTest || true' :app:testDebugUnitTest

swallowed or-exit 'bash tooling/check-c.sh || exit 1' tooling/check-c.sh
swallowed after-a-comment-sign 'true # bash tooling/check-c.sh' tooling/check-c.sh
swallowed only-if-another-fails 'true || bash tooling/check-c.sh' tooling/check-c.sh
swallowed printed 'echo tooling/check-c.sh' tooling/check-c.sh
swallowed piped 'bash tooling/check-c.sh | tee log' tooling/check-c.sh
swallowed no-errexit 'set +e\n          bash tooling/check-c.sh\n          true' tooling/check-c.sh
for off in '+ue' '-u +e' '+eu' '+o errexit'; do
  swallowed "no-errexit$off" "set $off\n          bash tooling/check-c.sh\n          true" tooling/check-c.sh
done
swallowed as-a-condition 'if bash tooling/check-c.sh; then true; fi' tooling/check-c.sh
swallowed in-the-background 'bash tooling/check-c.sh &' tooling/check-c.sh
swallowed then-something 'bash tooling/check-c.sh; true' tooling/check-c.sh
swallowed among-others 'echo first\n          bash tooling/check-c.sh' tooling/check-c.sh
swallowed before-others 'bash tooling/check-c.sh\n          true' tooling/check-c.sh
swallowed then-something-after-an-argument 'bash tooling/check-c.sh --all; true' tooling/check-c.sh
swallowed a-comment-after-an-argument 'bash tooling/check-c.sh --all # note' tooling/check-c.sh
swallowed an-expression 'bash tooling/check-c.sh ${{ env.EXTRA }}' tooling/check-c.sh
swallowed in-a-group '{\n          bash tooling/check-c.sh\n          } || echo failed' tooling/check-c.sh
swallowed after-an-or 'true ||\n          bash tooling/check-c.sh' tooling/check-c.sh
swallowed under-a-trap "trap 'exit 0' EXIT\n          bash tooling/check-c.sh" tooling/check-c.sh
swallowed no-errexit-quoted "set '+e'\n          bash tooling/check-c.sh\n          true" tooling/check-c.sh
for option in --dry-run -m -xtestDebugUnitTest --continue; do
  swallowed "gradle$option" "./gradlew $option :app:testDebugUnitTest" :app:testDebugUnitTest
done

# A shell without -e, named by the step, by its job or by the workflow.
make_tree step-shell
: > "$work/step-shell/tooling/check-c.sh"
printf '      - run: bash tooling/check-c.sh\n        shell: bash {0}\n' >> "$(workflow step-shell)"
expect_fail "$work/step-shell" 'tooling/check-c.sh is not run'

make_tree job-shell
: > "$work/job-shell/tooling/check-c.sh"
printf '  other:\n    defaults:\n      run:\n        shell: bash {0}\n    runs-on: ubuntu-latest\n    steps:\n      - run: bash tooling/check-c.sh\n' >> "$(workflow job-shell)"
expect_fail "$work/job-shell" 'tooling/check-c.sh is not run'

make_tree step-bash-env
: > "$work/step-bash-env/tooling/check-c.sh"
printf '      - run: bash tooling/check-c.sh\n        env:\n          BASH_ENV: x\n' >> "$(workflow step-bash-env)"
expect_fail "$work/step-bash-env" 'tooling/check-c.sh is not run'

make_tree job-bash-env
: > "$work/job-bash-env/tooling/check-c.sh"
printf '  other:\n    env:\n      BASH_ENV: x\n    runs-on: ubuntu-latest\n    steps:\n      - run: bash tooling/check-c.sh\n' >> "$(workflow job-bash-env)"
expect_fail "$work/job-bash-env" 'tooling/check-c.sh is not run'

make_tree another-demo
: > "$work/another-demo/tooling/run-b-demo.sh"
expect_fail "$work/another-demo" 'tooling/run-b-demo.sh is not run'

make_tree step-elsewhere
: > "$work/step-elsewhere/tooling/check-c.sh"
printf '      - run: bash tooling/check-c.sh\n        working-directory: vendor\n' >> "$(workflow step-elsewhere)"
expect_fail "$work/step-elsewhere" 'tooling/check-c.sh is not run'

make_tree job-elsewhere
: > "$work/job-elsewhere/tooling/check-c.sh"
printf '  other:\n    defaults:\n      run:\n        working-directory: vendor\n    runs-on: ubuntu-latest\n    steps:\n      - run: bash tooling/check-c.sh\n' >> "$(workflow job-elsewhere)"
expect_fail "$work/job-elsewhere" 'tooling/check-c.sh is not run'

make_tree workflow-shell
printf 'defaults:\n  run:\n    shell: bash {0}\n' >> "$(workflow workflow-shell)"
expect_fail "$work/workflow-shell" 'tooling/check-a.sh is not run'

# With plain bash, and with arguments over two lines, it counts.
make_tree plain-bash
: > "$work/plain-bash/tooling/check-c.sh"
printf '      - run: |\n          bash tooling/check-c.sh --all \\\n            "$HOME/x"\n        shell: bash\n' >> "$(workflow plain-bash)"
bash "$work/plain-bash/tooling/check-gates-wired.sh" >/dev/null

# A longer file name or another directory is not the gate.
make_tree name-continues
python3 - "$(workflow name-continues)" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace("./tooling/check-a.sh", "./tooling/check-a.sh.disabled"))
PY
expect_fail "$work/name-continues" 'tooling/check-a.sh is not run'

make_tree other-directory
python3 - "$(workflow other-directory)" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
p.write_text(p.read_text().replace("./tooling/check-a.sh", "vendor/tooling/check-a.sh"))
PY
expect_fail "$work/other-directory" 'tooling/check-a.sh is not run'

make_tree stale-excuse-is-wired
printf '      - run: bash tooling/check-docs-match.sh\n' >> "$(workflow stale-excuse-is-wired)"
expect_fail "$work/stale-excuse-is-wired" 'tooling/check-docs-match.sh is excused'

make_tree stale-excuse-is-gone
rm "$work/stale-excuse-is-gone/tooling/check-surface-bindings.sh"
expect_fail "$work/stale-excuse-is-gone" 'tooling/check-surface-bindings.sh is excused but is not a gate script'

make_tree excuse-without-reason
printf 'tooling/check-a.sh\n' >> "$work/excuse-without-reason/tooling/gates-excused.txt"
expect_fail "$work/excuse-without-reason" 'excuses tooling/check-a.sh without a reason'

make_tree excused-twice
printf 'tooling/check-docs-match.sh  again\n' >> "$work/excused-twice/tooling/gates-excused.txt"
expect_fail "$work/excused-twice" 'excuses tooling/check-docs-match.sh a second time'

make_tree no-excuse-list
rm "$work/no-excuse-list/tooling/gates-excused.txt"
expect_fail "$work/no-excuse-list" 'cannot read tooling/gates-excused.txt'

make_tree no-workflows
rm -r "$work/no-workflows/.github"
expect_fail "$work/no-workflows" 'no workflow files'

make_tree unparseable-workflow
printf '  bad: [unclosed\n' >> "$(workflow unparseable-workflow)"
expect_fail "$work/unparseable-workflow" 'cannot read'

# A machine without PyYAML must fail, not skip.
make_tree no-pyyaml
mkdir "$work/no-yaml-module"
printf 'raise ImportError("no yaml here")\n' > "$work/no-yaml-module/yaml.py"
expect_fail "$work/no-pyyaml" 'PyYAML is not installed' PYTHONPATH="$work/no-yaml-module"

echo "check-gates-wired-cases: pass controls and $refusals refusal cases (unwired gates and runners, comment and step-name mentions, steps and jobs that may fail or are off, a gate beside other lines or a swallowed failure, a shell without -e, a Gradle task left out or not run, a longer file name, another directory, both stale excuses, an excuse with no reason, a script excused twice, no excuse list, no workflows, an unparseable workflow, no PyYAML, the vector-floor step and each phone app's tests removed from the real ci.yml) gave the expected result"
