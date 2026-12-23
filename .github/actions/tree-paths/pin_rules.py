# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: The Guardrails ADR Authors

"""The workflow test is WorkflowTest in test_pinned_toolchain.py, with its reader workflow_reader.py and its rules
pin_rules.py. It reads the working-tree copies of the files in WORKFLOWS and ACTION_FILES, and PIN_ACTION_FILE, and
each of its rules is a text match. For a workflow or action in a form GitHub runs, whose working-tree copy is the
committed file byte for byte, it fails when, and claims to fail only when:
1. a job in a file in WORKFLOWS has an actions/checkout step, and the step after its first checkout is not the
   pin step, or the step after the pin is not the write step while the pin installs the toolchain or a run step
   of the job names a rustup proxy (a pin with install "false" may go without the write step);
2. a job in a file in WORKFLOWS has a step of a container action that does not take the pin in the form
   CONTAINER_PINS in pin_rules.py gives its class in ACTIONS, or that takes the written channel as step env in a
   job without the write step;
3. a file in WORKFLOWS or ACTION_DEFINITIONS holds a layout, a character or a key the reader does not read, or
   PIN_ACTION_FILE, read as text with CR and CRLF taken as line breaks, holds one;
4. a file in WORKFLOWS or ACTION_DEFINITIONS holds a step, job, action or runs key outside the key sets in
   pin_rules.py, or a job's first checkout takes an input outside CHECKOUT_INPUTS;
5. a file it reads holds a form that a fixture of the test expects it to refuse, in the place that fixture holds
   it, outside the declared allowlists.
The fixtures are the list. The test claims nothing about a form no fixture expects it to refuse, even one of the
same kind as a fixture's. It claims nothing about a committed file whose working-tree copy differs from it. It is
a tripwire for drift and mistakes in workflow edits. Every file it reads is under .github/**, which is trust core,
and review of an edit there by the trust-core evaluator set is the control against a hostile edit (design/02
TB-11, D-63).
"""

import re

from workflow_reader import (
    BLOCK_SCALAR, Unreadable, as_mapping, as_sequence, jobs_of, parse, text_of, values_of,
)

PIN_ACTION = "$/.github/actions/tree-paths"
PIN_ID = "toolchain"
WRITE_STEP = {
    "name": "Write RUSTUP_TOOLCHAIN to GITHUB_ENV",
    "shell": "bash",
    "run": 'echo "RUSTUP_TOOLCHAIN=${CHANNEL:?}" >> "$GITHUB_ENV"',
}
PIN_CHANNEL = "${{ steps.toolchain.outputs.channel }}"
WRITTEN_CHANNEL = "${{ env.RUSTUP_TOOLCHAIN }}"
WRITE_ENV = {"CHANNEL": PIN_CHANNEL}
CHANNEL_OUTPUT = "${{ steps.read.outputs.RUSTUP_TOOLCHAIN }}"
READ_STEP = """    - id: read
      shell: bash
      run: |
        for python in python3 python; do
          if "$python" -I -c "import tomllib" > /dev/null 2>&1; then
            "$python" -I -B "$GITHUB_ACTION_PATH/pinned_toolchain.py" HEAD >> "$GITHUB_OUTPUT"
            exit 0
          fi
        done
        echo "::error::GRDR-GATE-0006 no Python with tomllib on this runner"
        exit 1
    - if: inputs.install == 'true'
"""
LOCAL_WORKFLOW = re.compile(r"[.$]/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml")

STEP_KEYS = {"name", "id", "uses", "with", "run", "shell", "env", "if", "working-directory", "timeout-minutes",
             "continue-on-error"}
PIN_KEYS = {"id", "uses", "with"}
PIN_INPUTS = {"install"}
WRITE_KEYS = {"name", "shell", "env", "run"}
CHECKOUT_INPUTS = {"persist-credentials", "fetch-depth", "sparse-checkout", "sparse-checkout-cone-mode"}
JOB_KEYS = {"name", "needs", "if", "runs-on", "timeout-minutes", "permissions", "outputs", "strategy", "defaults",
            "steps", "uses", "with", "secrets", "environment"}
ACTION_KEYS = {"name", "description", "inputs", "outputs", "runs"}
COMPOSITE_KEYS = {"using", "steps"}

CHECKS_OUT = "checks out the repository"
TAKES_STEP_ENV = "runs cargo in its own container, which takes the written channel as step env"
TAKES_RUST_VERSION = "runs cargo in its own container, which installs the pin's channel from its rust-version input"
CONTAINER_PINS = {
    TAKES_STEP_ENV: ("env", "RUSTUP_TOOLCHAIN", WRITTEN_CHANNEL),
    TAKES_RUST_VERSION: ("with", "rust-version", PIN_CHANNEL),
}
ACTIONS = {
    "$/.github/actions/install-tool": None,
    "$/.github/actions/pins": None,
    "EmbarkStudios/cargo-deny-action": TAKES_RUST_VERSION,
    "Swatinem/rust-cache": None,
    "actions/attest-build-provenance": None,
    "actions/checkout": CHECKS_OUT,
    "actions/configure-pages": None,
    "actions/create-github-app-token": None,
    "actions/deploy-pages": None,
    "actions/download-artifact": None,
    "actions/upload-artifact": None,
    "actions/upload-pages-artifact": None,
    "github/codeql-action/analyze": None,
    "github/codeql-action/init": None,
    "github/codeql-action/upload-sarif": None,
    "google/clusterfuzzlite/actions/build_fuzzers": TAKES_STEP_ENV,
    "google/clusterfuzzlite/actions/run_fuzzers": TAKES_STEP_ENV,
    "google/osv-scanner-action/osv-scanner-action": None,
    "googleapis/release-please-action": None,
    "ossf/scorecard-action": None,
    "sigstore/cosign-installer": None,
    "step-security/harden-runner": None,
    "zizmorcore/zizmor-action": None,
}

CARGO_READS = "cargo book, Environment variables, Environment variables Cargo reads"
CARGO_CONFIG = "cargo book, Environment variables, Configuration environment variables"
REFUSED_VARIABLES = {
    "RUSTC": CARGO_READS,
    "RUSTC_WRAPPER": CARGO_READS,
    "RUSTC_WORKSPACE_WRAPPER": CARGO_READS,
    "RUSTDOC": CARGO_READS,
    "RUSTFMT": CARGO_READS,
    "CARGO": CARGO_READS,
    "CARGO_HOME": CARGO_READS,
    "CARGO_BUILD_RUSTC": CARGO_CONFIG,
    "CARGO_BUILD_RUSTC_WRAPPER": CARGO_CONFIG,
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER": CARGO_CONFIG,
    "CARGO_BUILD_RUSTDOC": CARGO_CONFIG,
    "BASH_ENV": "bash manual, Bash Startup Files: sourced by every non-interactive bash, the write step's included",
    "ACTIONS_ALLOW_UNSECURE_COMMANDS": "GitHub Actions docs, Workflow commands: turns set-env and add-path back on",
}
ENV_WRITES = {}
BPF_NIGHTLY_WORKFLOWS = ("images.yml", "kernel-object.yml", "release.yml")
BPF_NIGHTLY_COMMANDS = {
    'rustup toolchain install "$RUST_NIGHTLY_TOOLCHAIN" --profile minimal --component rust-src': "installs the dated nightly toolchain for the bpfel-unknown-none kernel object build",
    'PATH="$BPF_LINKER_DIR:$PATH" cargo +"$RUST_NIGHTLY_TOOLCHAIN" build --release --locked --manifest-path bpf/grdr-sensor-linux-bpf/Cargo.toml --features kernel-programs --bin "$OBJECT_NAME" --target bpfel-unknown-none -Z build-std=core': "builds bpf/grdr-sensor-linux-bpf with the dated nightly toolchain for bpfel-unknown-none",
}
BPF_NIGHTLY_LINES = {
    (workflow, command): why
    for workflow in BPF_NIGHTLY_WORKFLOWS
    for command, why in BPF_NIGHTLY_COMMANDS.items()
}
BPF_NIGHTLY_LINES.update({
    (
        "kernel-object.yml",
        'rustup toolchain install "$RUST_NIGHTLY_TOOLCHAIN" --profile minimal --component rust-src --component clippy',
    ): "installs the dated nightly toolchain with clippy for the bpfel-unknown-none kernel program lint",
    (
        "kernel-object.yml",
        'PATH="$BPF_LINKER_DIR:$PATH" cargo +"$RUST_NIGHTLY_TOOLCHAIN" clippy --locked --manifest-path bpf/grdr-sensor-linux-bpf/Cargo.toml --features kernel-programs --bin "$OBJECT_NAME" --target bpfel-unknown-none -Z build-std=core -- -D warnings',
    ): "lints bpf/grdr-sensor-linux-bpf with the dated nightly toolchain for bpfel-unknown-none",
})
STATUS_CONDITIONS = {
    ("dast.yml", "baseline", "actions/upload-artifact"): "uploads the scan reports and the server log after a failed scan; runs no cargo",
    ("lab.yml", "cell", "actions/upload-artifact"): "uploads lab evidence after a failed cell; runs no cargo",
}

RUSTUP = re.compile(r"rustup", re.I)
RUSTUP_PROXY = r"(?:cargo(?:-[a-z0-9_-]+)?|rustc|rustdoc|rustfmt|rust-[a-z0-9_-]+|clippy-driver|miri|rls)"
PLUS_TOOLCHAIN = re.compile(rf"(?<![\w-]){RUSTUP_PROXY}(?:\.exe)?[\"']?[\s\\\"']+\+", re.I)
VARIABLE_ASSIGNMENT = re.compile(rf"(?<![\w-])(?:{'|'.join(REFUSED_VARIABLES)})\s*=", re.I)
ENV_FILE_WRITE = re.compile(r"github_env|github_path|::set-env|::add-path", re.I)
STATUS_FUNCTION = re.compile(r"\b(?:always|failure|cancelled)\s*\(|!\s*success\s*\(", re.I)
RUNNER_CARGO = re.compile(rf"(?<![\w-]){RUSTUP_PROXY}(?:\.exe)?(?![\w-])", re.I)


def action_of(step):
    uses = step.get("uses")
    return None if uses is None else (text_of(uses) or BLOCK_SCALAR).partition("@")[0]


def refused_env_keys(value, name):
    if isinstance(value.data, list):
        return [problem for child in value.data for problem in refused_env_keys(child, name)]
    if not isinstance(value.data, dict):
        return []
    problems = []
    for key, child in value.data.items():
        if key == "env" and isinstance(child.data, dict):
            problems += [f"{name} line {child.number}: env sets {variable}" for variable in child.data
                         if variable.upper() in REFUSED_VARIABLES]
        problems += refused_env_keys(child, name)
    return problems


def step_problems(where, step):
    problems = [f"{where}: a step holds {key}" for key in sorted(set(step) - STEP_KEYS)]
    action = action_of(step)
    if action not in ACTIONS and action not in (None, PIN_ACTION):
        problems.append(f"{where}: {action} is not classified in ACTIONS")
    return problems


def status_problems(name, job_id, step):
    condition = text_of(step.get("if")) or ""
    allowed = (name, job_id, action_of(step)) in STATUS_CONDITIONS and "run" not in step
    if STATUS_FUNCTION.search(condition) and not allowed:
        return [f"{name} {job_id}: a step runs after a failure ({condition})"]
    return []


def pin_step_problems(job_id, step):
    problems = [f"{job_id}: the pin step has {key}" for key in sorted(set(step) - PIN_KEYS)]
    if text_of(step.get("id")) != PIN_ID or text_of(step.get("uses")) != PIN_ACTION:
        problems.append(f"{job_id}: the step after the checkout is not the pin action with id {PIN_ID}")
    inputs = values_of(step.get("with"), "the pin's inputs")
    problems += [f"{job_id}: the pin step takes {key}" for key in sorted(set(inputs) - PIN_INPUTS)]
    return problems


def is_write_step(step):
    written = {key: text_of(value) for key, value in step.items() if key != "env"}
    return set(step) == WRITE_KEYS and written == WRITE_STEP and values_of(step["env"], "the write's env") == WRITE_ENV


def run_lines(step, lines):
    number = step["run"].number
    key_line = lines[number - 1]
    if text_of(step["run"]) != BLOCK_SCALAR:
        return [key_line]
    key_indent = len(key_line) - len(key_line.lstrip(" -"))
    block = []
    for line in lines[number:]:
        if line.strip() and len(line) - len(line.lstrip(" ")) <= key_indent:
            break
        block.append(line)
    return block


def runner_cargo_problems(job_id, steps, lines):
    return [f"{job_id}: runs {found[0]!r} on the runner, where the pin with install false put no toolchain"
            for step in steps if "run" in step for line in run_lines(step, lines)
            for found in RUNNER_CARGO.finditer(line)]


def checkout_problems(job_id, steps, actions, allowed_lines, lines):
    first = next(at for at, action in enumerate(actions) if ACTIONS.get(action) == CHECKS_OUT)
    inputs = values_of(steps[first].get("with"), "the checkout's inputs")
    problems = [f"{job_id}: the checkout takes {key}" for key in sorted(set(inputs) - CHECKOUT_INPUTS)]
    if first + 1 >= len(steps) or action_of(steps[first + 1]) != PIN_ACTION:
        return problems + [f"{job_id}: checks out and does not pin the toolchain in the next step"], False
    pin = steps[first + 1]
    problems += pin_step_problems(job_id, pin)
    write = steps[first + 2] if first + 2 < len(steps) else None
    if write is not None and is_write_step(write):
        allowed_lines.update((write["name"].number, write["run"].number))
        return problems, True
    if values_of(pin.get("with"), "the pin's inputs").get("install") != "false":
        return problems + [f"{job_id}: the step after the pin does not write its channel as RUSTUP_TOOLCHAIN"], False
    return problems + runner_cargo_problems(job_id, steps, lines), False


def container_pin_problems(job_id, steps, actions, writes, allowed_lines):
    problems = []
    for step, action in zip(steps, actions):
        if ACTIONS.get(action) not in CONTAINER_PINS:
            continue
        section, key, value = CONTAINER_PINS[ACTIONS[action]]
        pinned = as_mapping(step[section], f"a step's {section}").get(key) if section in step else None
        if text_of(pinned) != value:
            problems.append(f"{job_id}: {action} does not take the pin as its {section}.{key}")
        elif value == WRITTEN_CHANNEL and not writes:
            problems.append(f"{job_id}: {action} takes RUSTUP_TOOLCHAIN in a job that does not write it")
        else:
            allowed_lines.add(pinned.number)
    return problems


def job_problems(name, job_id, job, steps, allowed_lines, lines):
    problems = [f"{job_id}: the job holds {key}" for key in sorted(set(job) - JOB_KEYS)]
    if "uses" in job:
        called = text_of(job["uses"]) or ""
        return problems + ([] if LOCAL_WORKFLOW.fullmatch(called) else [f"{job_id}: calls a workflow outside this repository"])
    problems += [problem for step in steps for problem in step_problems(job_id, step)]
    actions = [action_of(step) for step in steps]
    writes = False
    if any(ACTIONS.get(action) == CHECKS_OUT for action in actions):
        problems += [problem for step in steps for problem in status_problems(name, job_id, step)]
        pin_problems, writes = checkout_problems(job_id, steps, actions, allowed_lines, lines)
        problems += pin_problems
    return problems + container_pin_problems(job_id, steps, actions, writes, allowed_lines)


def _line_index_at(lines, pos):
    offset = 0
    for idx, line in enumerate(lines):
        next_offset = offset + len(line) + 1
        if pos < next_offset:
            return idx
        offset = next_offset
    return max(0, len(lines) - 1)


def text_problems(text, allowed_lines, name):
    lines = text.split("\n")
    problems = []
    for found in PLUS_TOOLCHAIN.finditer(text):
        start_line = _line_index_at(lines, found.start())
        end_line = _line_index_at(lines, max(found.start(), found.end() - 1))
        if start_line == end_line and (name, lines[start_line].strip()) in BPF_NIGHTLY_LINES:
            continue
        problems.append(f"{name}: gives a rustup proxy a +toolchain argument: {found[0]!r}")
    problems += [f"{name}: sets {found[0]!r}" for found in VARIABLE_ASSIGNMENT.finditer(text)]
    for number, line in enumerate(lines, 1):
        if number in allowed_lines or (name, line.strip()) in ENV_WRITES:
            continue
        if RUSTUP.search(line) and (name, line.strip()) not in BPF_NIGHTLY_LINES:
            problems.append(f"{name} line {number}: names rustup outside the pin")
        if ENV_FILE_WRITE.search(line):
            problems.append(f"{name} line {number}: writes GITHUB_ENV or GITHUB_PATH outside the pin")
    return problems


def workflow_problems(text, name="fixture.yml"):
    allowed_lines = set()
    lines = text.split("\n")
    try:
        root = parse(text)
        problems = [problem for job_id, job, steps in jobs_of(root)
                    for problem in job_problems(name, job_id, job, steps, allowed_lines, lines)]
    except Unreadable as error:
        return [str(error)]
    return problems + refused_env_keys(root, name) + text_problems(text, allowed_lines, name)


def action_problems(text, name="fixture/action.yml"):
    try:
        root = parse(text)
        action = as_mapping(root, "the action")
        problems = [f"{name}: the action holds {key}" for key in sorted(set(action) - ACTION_KEYS)]
        runs = as_mapping(action["runs"], "runs") if "runs" in action else {}
        problems += [f"{name}: runs holds {key}" for key in sorted(set(runs) - COMPOSITE_KEYS)]
        if text_of(runs.get("using")) != "composite":
            problems.append(f"{name}: not a composite action")
        steps = [as_mapping(step, "a step") for step in as_sequence(runs["steps"], "steps")] if "steps" in runs else []
    except Unreadable as error:
        return [str(error)]
    problems += [problem for step in steps for problem in step_problems(name, step)]
    problems += [f"{name}: a step runs after a failure" for step in steps if STATUS_FUNCTION.search(text_of(step.get("if")) or "")]
    return problems + refused_env_keys(root, name) + text_problems(text, set(), name)


def pin_action_problems(text):
    try:
        action = as_mapping(parse(text), "the pin action")
        outputs = as_mapping(action["outputs"], "outputs")
        channel = values_of(outputs.get("channel"), "the channel output") if set(outputs) == {"channel"} else {}
        runs = as_mapping(action["runs"], "runs")
        steps = [set(as_mapping(step, "a step")) for step in as_sequence(runs["steps"], "steps")]
    except (Unreadable, KeyError) as error:
        return [f"the pin action: {error}"]
    problems = [] if channel.get("value") == CHANNEL_OUTPUT else ["the channel output is not the reader's channel"]
    if steps != [{"id", "shell", "run"}, {"if", "shell", "env", "run"}] or READ_STEP not in text:
        problems.append("the pin action's steps are not the read step and the install step")
    if text.count("GITHUB_OUTPUT") != 1 or ENV_FILE_WRITE.search(text.partition("\nruns:\n")[2]):
        problems.append("the pin action writes an output or the environment outside the read step")
    return problems

