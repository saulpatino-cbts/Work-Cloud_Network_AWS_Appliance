"""The Terraform toolchain guards of AWS #146, broken one way at a time.

`scripts/ci/test_workflow_regressions.py` holds nine checks over the Terraform
toolchain: three on the composite action that is now the only way to install
the CLI (AWS #146), four on the provider lock files and the roots they belong
to (AWS #138), and two on 300's coverage of those roots (AWS #149). Eight are
pure; `validate_reaches_every_root` also RUNS the workflow step's own shell
body against a recording `terraform` stub, because a textual check would be
satisfied by a second hardcoded list that happened to agree today. This suite copies the tree, breaks one thing
in the copy, and asserts set EQUALITY between the checks that then report a
problem and the checks the case names.

Equality, not membership, is what keeps it honest in both directions: a check
that stops firing turns its own case red, and a check that fired on
everything would turn every other case red at once. The cases expecting
`set()` are false positives an earlier version of these guards produced, kept
as cases so that nobody reintroduces one.

**The UNMUTATED control comes first and matters most.** A guard that fires on
a correct tree is itself a failure, and without the control a mutation's red
could be the sandbox rather than the mutation -- `test_an_unmutated_copy_
passes_every_check` is what makes each result attributable.

Why this file exists separately from the suite that owns the checks: these
cases run the checks dozens of times over copies of the whole tree, and the
AWS #140 harness (`test_terraform_guard_mutations.py`) already showed that a
mutation matrix reads better, and fails more legibly, as its own `300-validate`
step than buried in a general workflow suite.

What this suite does NOT do: it never runs `terraform`, so it says nothing
about what `terraform init` would resolve or what is deployed. It is a check
on the checks.
"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402
import test_workflow_regressions as guards  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
LOCK_FILE = guards.LOCK_FILE
COMPOSITE = "/".join(guards.COMPOSITE_PARTS)
#: The installer SHA the composite pins today. Spelled out here so a mutation
#: can write a *different* direct call without reading the composite first.
UPSTREAM = "hashicorp/setup-terraform@dfe3c3f87815947d99a8997f908cb6525fc44e9e"
#: A sandbox workflow must take a number that already exists, or this
#: repository's "every workflow number named in a tracked file must exist"
#: guard reports this file as a stale reference. The Azure sibling's first
#: attempt used a number that did not exist; renaming it was the honest fix,
#: and adding an exclusion to that guard would have weakened it.
SANDBOX_WORKFLOW = "300-extra.yaml"


# ─── the sandbox ─────────────────────────────────────────────────────────────


def _copy_tree(destination):
    """The parts of the repository the toolchain checks read."""
    # `scripts` joined the list for AWS #149: the validate step now asks
    # `scripts/ci/terraform_roots.py` which roots exist, and the measured
    # half of `validate_reaches_every_root` runs that step inside the copy.
    for relative in ((".github",), ("infra", "terraform"), ("scripts",)):
        shutil.copytree(
            ROOT.joinpath(*relative),
            destination.joinpath(*relative),
            # `__pycache__` joined the list with `scripts` (AWS #149): a
            # step earlier in this same CI job has already imported these
            # guards, so the bytecode exists by the time this runs, it is not
            # UTF-8, and `_rewrite_all` would fail on it before any case ran.
            ignore=shutil.ignore_patterns(".terraform", "worktrees", "__pycache__"),
        )
    return destination


def _read(path):
    """Through `tf_source`, which normalises line endings.

    A mutation anchor that assumed one ending would be green on Windows and
    red on `ubuntu-latest`, which is the trap the Azure sibling hit.
    `.gitattributes` pins checkouts to LF since AWS #150; the normalisation
    stays, because these fixtures are written here rather than checked out.
    """
    return tf_source.read(path)


def _write(path, text, newline="\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline=newline)


def _sub(path, old, new, count=1):
    text = _read(path)
    assert text.count(old) >= count, "mutation anchor missing in %s: %r" % (path, old)
    _write(path, text.replace(old, new, count))


def _rewrite_all(base, newline):
    for path in base.rglob("*"):
        if path.is_file():
            _write(path, _read(path), newline)


# ─── the mutations: the composite action and its call sites ──────────────────


def _mutation_a_workflow_calls_the_upstream_action_directly(base):
    """The failure mode AWS #146 removed: a new job that installs its own."""
    _sub(
        base / ".github/workflows/300-validate.yml",
        "      - name: Set up Terraform\n",
        "      - name: Set up Terraform (its own way)\n"
        "        uses: " + UPSTREAM + "\n"
        "        with:\n"
        "          terraform_version: 1.17.3\n"
        "          terraform_wrapper: false\n"
        "      - name: Set up Terraform\n",
    )


def _mutation_the_direct_call_is_in_a_yaml_workflow(base):
    """GitHub reads `*.yaml` as readily as `*.yml`; a guard must too."""
    _write(
        base / ".github/workflows" / SANDBOX_WORKFLOW,
        "name: extra\non:\n  workflow_dispatch:\njobs:\n  tf:\n"
        "    runs-on: ubuntu-latest\n    steps:\n"
        "      - uses: actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0\n"
        "      - uses: " + UPSTREAM + "\n",
    )


def _mutation_the_owner_is_spelled_differently(base):
    """GitHub resolves the action whatever the case; a guard must too."""
    _sub(
        base / ".github/workflows/300-validate.yml",
        "      - name: Set up Terraform\n",
        "      - name: Set up Terraform (its own way)\n"
        "        uses: HashiCorp/Setup-Terraform@dfe3c3f87815947d99a8997f908cb6525fc44e9e\n"
        "      - name: Set up Terraform\n",
    )


def _mutation_the_use_hides_in_a_second_composite_action(base):
    """Outside `.github/workflows/`, where a workflow reader never looks."""
    _write(
        base / ".github/actions/tf-setup/action.yml",
        "name: tf\ndescription: tf\nruns:\n  using: composite\n  steps:\n"
        "    - uses: " + UPSTREAM + "\n"
        "      with:\n        terraform_wrapper: false\n",
    )


def _mutation_a_comment_mentions_the_upstream_action(base):
    """Nothing is wrong with this tree: history may quote the old call."""
    _sub(
        base / ".github/workflows/300-validate.yml",
        "jobs:\n",
        "# history: this once read `uses: hashicorp/setup-terraform@v1`\njobs:\n",
    )


def _mutation_the_composite_drops_the_version(base):
    """Back to `latest`, in the one file that was supposed to prevent it."""
    _sub(base.joinpath(*guards.COMPOSITE_PARTS), "        terraform_version: 1.17.3\n", "")


def _mutation_the_composite_pins_a_range(base):
    """A range is a floating pin wearing a pinned pin's clothes: two runs of
    the same commit can still resolve two different patch releases."""
    _sub(
        base.joinpath(*guards.COMPOSITE_PARTS),
        "        terraform_version: 1.17.3\n",
        '        terraform_version: "~> 1.17"\n',
    )


def _mutation_the_composite_leaves_the_wrapper_on(base):
    _sub(
        base.joinpath(*guards.COMPOSITE_PARTS),
        "        terraform_wrapper: false\n",
        "        terraform_wrapper: true\n",
    )


def _mutation_the_composite_stops_recording_the_version(base):
    _sub(
        base.joinpath(*guards.COMPOSITE_PARTS),
        "      run: terraform version\n",
        "      run: echo skipped\n",
    )


def _mutation_the_composite_is_deleted(base):
    """Every call site still names it, and nothing installs Terraform."""
    base.joinpath(*guards.COMPOSITE_PARTS).unlink()


def _mutation_a_call_site_passes_a_version_of_its_own(base):
    """The call site regains the thing AWS #146 took away from it."""
    _sub(
        base / ".github/workflows/350-drift-dev.yml",
        "        uses: ./.github/actions/setup-terraform\n",
        "        uses: ./.github/actions/setup-terraform\n"
        "        with:\n          terraform_version: 1.16.0\n",
    )


def _mutation_a_call_site_loses_its_checkout(base):
    """A local composite action cannot resolve before the checkout, and the
    run-time error names a missing action rather than a missing checkout."""
    _sub(
        base / ".github/workflows/360-drift-prod.yml",
        "      - name: Checkout\n"
        "        uses: actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0  # v7.0.0\n\n",
        "",
    )


# ─── the mutations: roots, lock files and constraints ────────────────────────


def _mutation_a_root_loses_its_lock_file(base):
    (base / "infra/terraform/environments/prod/workload" / LOCK_FILE).unlink(
        missing_ok=True
    )


def _mutation_a_lock_file_covers_one_platform(base):
    path = base / "infra/terraform/environments/dev/platform" / LOCK_FILE
    kept = []
    seen = 0
    for line in _read(path).split("\n"):
        if '"h1:' in line:
            seen += 1
            if seen > 1:
                continue
        kept.append(line)
    _write(path, "\n".join(kept))


def _mutation_a_lock_file_drops_a_provider(base):
    path = base / "infra/terraform/environments/dev/workload" / LOCK_FILE
    text = _read(path)
    start = text.index('provider "registry.terraform.io/hashicorp/time"')
    end = text.index("\n}\n", start) + len("\n}\n")
    _write(path, text[:start] + text[end:])


def _mutation_a_root_adds_a_provider_with_no_source(base):
    _sub(
        base / "infra/terraform/environments/dev/platform/providers.tf",
        "  required_providers {\n",
        '  required_providers {\n    random = {\n      version = "~> 3.0"\n    }\n',
    )


def _mutation_two_roots_disagree_on_a_provider(base):
    """`dev/platform` keeps `hashicorp/aws`; `prod/platform` is pointed at a
    different namespace's fork of the same provider name. The two roots now
    mean different things by `aws`, and the lock file -- which records the
    full source address, not the local name -- is what notices."""
    _sub(
        base / "infra/terraform/environments/prod/platform/providers.tf",
        '      source  = "hashicorp/aws"\n',
        '      source  = "opentofu/aws"\n',
    )


def _mutation_a_module_gains_a_lock_file(base):
    shutil.copyfile(
        base / "infra/terraform/environments/dev/platform" / LOCK_FILE,
        base / "infra/terraform/modules/ai" / LOCK_FILE,
    )


def _mutation_the_pin_is_older_than_the_roots_require(base):
    _sub(
        base.joinpath(*guards.COMPOSITE_PARTS),
        "        terraform_version: 1.17.3\n",
        "        terraform_version: 1.8.0\n",
    )


def _mutation_a_root_declares_a_newer_terraform(base):
    """The real constraint moves and a stale one is left in a comment.

    The decoy is the point: a reader that did not strip comments would find
    the old, satisfied constraint and report nothing.
    """
    _sub(
        base / "infra/terraform/environments/dev/workload/providers.tf",
        '  required_version = ">= 1.9.0, < 2.0.0"',
        '  /* required_version = ">= 1.9.0, < 2.0.0" */\n'
        '    required_version = ">= 1.20.0, < 2.0.0"',
    )


def _mutation_a_module_declares_a_newer_terraform(base):
    _sub(
        base / "infra/terraform/modules/compute/providers.tf",
        '  required_version = "~> 1.9"',
        '  required_version = "~> 1.20"',
    )


def _mutation_a_nested_root_appears(base):
    """A new environment directory, with no lock file.

    Since AWS #149 the validate step discovers it and reaches it with no edit,
    so only the lock-file check has anything to say -- which is the whole
    point of the change: the new root gets the SAME treatment, not a weaker
    one, and the one thing still missing is reported.
    """
    _add_environment_root(base, "platform", under="stage", with_lock=False)


#: The shape 300's validate step must keep (AWS #149): ask the shared
#: discovery, read its answers. Spelled out so a mutation can put the old
#: hardcoded list back exactly as it stood.
DISCOVERED_LOOP = (
    '          roots="$(python3 scripts/ci/terraform_roots.py)"\n'
    "          while IFS= read -r dir; do\n"
    '            [ -n "${dir}" ] || continue'
)
HARDCODED_LOOP = (
    "          for root in dev/platform dev/workload prod/platform prod/workload; do\n"
    '            dir="infra/terraform/environments/${root}"'
)
HERE_STRING = '          done <<< "${roots}"'


def _mutation_the_validate_step_hardcodes_its_root_list(base):
    """Back to a list in the workflow: a second source of truth (AWS #149)."""
    path = base / ".github/workflows/300-validate.yml"
    _sub(path, DISCOVERED_LOOP, HARDCODED_LOOP)
    _sub(path, HERE_STRING, "          done")


def _mutation_the_validate_step_filters_discoverys_answer(base):
    """Discovery is still called; one of its answers is dropped on the way.

    The textual half of the check cannot see this -- the step still invokes
    the shared discovery and still names no path of its own. Only running the
    step does, which is why the check runs it.
    """
    _sub(
        base / ".github/workflows/300-validate.yml",
        'roots="$(python3 scripts/ci/terraform_roots.py)"',
        'roots="$(python3 scripts/ci/terraform_roots.py | head -n 1)"',
    )


def _mutation_the_discovery_call_hides_behind_a_comment_decoy(base):
    """The call is commented out and the old list runs; the comment remains.

    A reader that did not strip shell comments would find the discovery call
    in the body and report nothing -- the evasion an adversarial review used
    against the previous, textual form of this check.
    """
    path = base / ".github/workflows/300-validate.yml"
    _sub(
        path,
        DISCOVERED_LOOP,
        "          # roots=\"$(python3 scripts/ci/terraform_roots.py)\"\n"
        + HARDCODED_LOOP,
    )
    _sub(path, HERE_STRING, "          done")


def _mutation_the_fmt_step_stops_being_recursive(base):
    """Without `-recursive`, fmt reads one directory and passes on the rest."""
    _sub(
        base / ".github/workflows/300-validate.yml",
        "terraform fmt -check -recursive infra/terraform/",
        "terraform fmt -check infra/terraform/environments/dev/platform",
    )


def _add_environment_root(base, name, under="dev", with_lock=True):
    """A new `environments/<under>/<name>` root, complete and correct.

    Copied from `dev/platform` so its `required_providers` and its lock file
    agree with every other root: every AWS #138 assertion must stay green, or
    a case built on this would be caught by the wrong one.
    """
    destination = base / "infra/terraform/environments" / under / name
    shutil.copytree(base / "infra/terraform/environments/dev/platform", destination)
    if not with_lock:
        (destination / LOCK_FILE).unlink(missing_ok=True)
    return destination


def _mutation_new_root_is_locked_but_never_validated(base):
    """The defect AWS #149 was filed about, reproduced end to end.

    A new `environments/<env>/<stack>` arrives carrying its lock file, so
    every AWS #138 assertion is satisfied, and the workflow's hardcoded loop
    has never heard of it. Before the fix the build was green and the root was
    never `fmt`-checked or `validate`d.
    """
    _add_environment_root(base, "extra")
    _mutation_the_validate_step_hardcodes_its_root_list(base)


def _mutation_a_new_root_needs_no_edit_to_300(base):
    """The acceptance criterion of AWS #149, as a case that must stay green.

    A root appears in the tree with its lock file and nothing else changes.
    Discovery finds it, the workflow step reaches it, and no check fires.
    Paired with the case above, which is the same tree with the workflow
    reverted to its list: red there, green here.
    """
    _add_environment_root(base, "covered")


def _mutation_a_fabricated_module_call_demotes_a_root(base):
    path = base / "infra/terraform/environments/dev/platform/main.tf"
    _write(
        path,
        _read(path) + '\nmodule "pw" {\n  source = "../../prod/workload"\n}\n',
    )


def _mutation_a_commented_out_module_call_names_a_real_root(base):
    """Nothing is wrong with this tree: a commented call calls nothing."""
    path = base / "infra/terraform/environments/dev/workload/main.tf"
    _write(
        path,
        '# module "x" { source = "../../prod/workload" }\n'
        '/* module "y" { source = "../../prod/platform" } */\n' + _read(path),
    )


def _comment_out_the_observability_module(base, wrap):
    """`modules/observability` is called from both workload roots and nowhere
    else, so commenting out both calls leaves a configuration directory that
    nothing calls -- which is precisely how `discover_roots` recognises a
    root. The module becomes a root with no lock file that 300's validate
    step still reaches, because it discovers its roots -- so the lock-file
    check is the only one with anything to say. A reader that did not strip
    comments would still see
    the module as called and report nothing."""
    for environment in ("dev", "prod"):
        _sub(
            base / ("infra/terraform/environments/%s/workload/main.tf" % environment),
            '  source = "../../../modules/observability"\n',
            wrap,
        )


def _mutation_a_hash_comment_hides_a_module_call(base):
    _comment_out_the_observability_module(
        base, '  # source = "../../../modules/observability"\n'
    )


def _mutation_a_block_comment_hides_a_module_call(base):
    _comment_out_the_observability_module(
        base, '  /* source = "../../../modules/observability" */\n'
    )


def _mutation_a_root_calls_a_registry_module(base):
    """Nothing is wrong with this tree: a registry source is not a local one."""
    path = base / "infra/terraform/environments/dev/platform/main.tf"
    _write(
        path,
        _read(path) + '\nmodule "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n',
    )


_UPSTREAM = {"no_direct_upstream_use"}
_COMPOSITE = {"composite_is_pinned"}
_CALL_SITES = {"call_sites_pass_nothing"}
_LOCKED = {"roots_are_locked"}
_CONSTRAINTS = {"pin_meets_constraints"}
_LOOP = {"validate_reaches_every_root"}
_FMT = {"fmt_covers_the_tree"}

MUTATIONS = (
    # --- the composite action is the only installer (AWS #146) -------------
    ("a workflow calls the upstream action directly",
     _mutation_a_workflow_calls_the_upstream_action_directly, _UPSTREAM),
    ("the direct call is in a *.yaml workflow",
     _mutation_the_direct_call_is_in_a_yaml_workflow, _UPSTREAM),
    ("the action owner is spelled HashiCorp",
     _mutation_the_owner_is_spelled_differently, _UPSTREAM),
    ("the use hides in a second composite action",
     _mutation_the_use_hides_in_a_second_composite_action, _UPSTREAM),
    ("a comment mentions the upstream action",
     _mutation_a_comment_mentions_the_upstream_action, set()),
    ("the composite drops terraform_version",
     _mutation_the_composite_drops_the_version, _COMPOSITE),
    ("the composite pins a range rather than an exact version",
     _mutation_the_composite_pins_a_range, _COMPOSITE),
    ("the composite leaves the output wrapper on",
     _mutation_the_composite_leaves_the_wrapper_on, _COMPOSITE),
    ("the composite stops recording which Terraform ran",
     _mutation_the_composite_stops_recording_the_version, _COMPOSITE),
    ("the composite action is deleted", _mutation_the_composite_is_deleted, _COMPOSITE),
    ("a call site passes a version of its own",
     _mutation_a_call_site_passes_a_version_of_its_own, _CALL_SITES),
    ("a call site loses the checkout before it",
     _mutation_a_call_site_loses_its_checkout, _CALL_SITES),
    # --- roots, lock files and constraints (AWS #138) ----------------------
    ("a root loses its lock file", _mutation_a_root_loses_its_lock_file, _LOCKED),
    ("a lock file covers only one platform",
     _mutation_a_lock_file_covers_one_platform, _LOCKED),
    ("a lock file drops a provider", _mutation_a_lock_file_drops_a_provider, _LOCKED),
    ("a root adds a provider with no source",
     _mutation_a_root_adds_a_provider_with_no_source, _LOCKED),
    ("two roots disagree on which provider `aws` is",
     _mutation_two_roots_disagree_on_a_provider, _LOCKED),
    ("a module gains an inert lock file", _mutation_a_module_gains_a_lock_file,
     {"no_module_lock"}),
    ("the pin is older than the roots allow",
     _mutation_the_pin_is_older_than_the_roots_require, _CONSTRAINTS),
    ("a root requires a newer Terraform, old constraint left in a comment",
     _mutation_a_root_declares_a_newer_terraform, _CONSTRAINTS),
    ("a module requires a newer Terraform",
     _mutation_a_module_declares_a_newer_terraform, _CONSTRAINTS),
    ("a nested root appears with no lock file", _mutation_a_nested_root_appears,
     _LOCKED),
    # --- 300 must ask for its roots, not keep a list (AWS #149) -----------
    ("the validate step hardcodes its root list again",
     _mutation_the_validate_step_hardcodes_its_root_list, _LOOP),
    ("the validate step calls discovery and filters the answer",
     _mutation_the_validate_step_filters_discoverys_answer, _LOOP),
    ("the discovery call hides in a comment while a list runs",
     _mutation_the_discovery_call_hides_behind_a_comment_decoy, _LOOP),
    ("the fmt step stops being recursive",
     _mutation_the_fmt_step_stops_being_recursive, _FMT),
    ("a new root is locked but never validated (the AWS #149 defect)",
     _mutation_new_root_is_locked_but_never_validated, _LOOP),
    ("a new root needs no edit to 300 (the AWS #149 acceptance criterion)",
     _mutation_a_new_root_needs_no_edit_to_300, set()),
    # The demoted root's providers become dev/platform's problem too, which
    # is why roots_are_locked is in this set: the fabrication does not just
    # hide a root, it changes what the calling root has to lock.
    ("a fabricated module call demotes a root",
     _mutation_a_fabricated_module_call_demotes_a_root,
     {"environments_are_roots", "no_module_lock"} | _LOCKED),
    ("a `#` comment hides a module call, promoting the module to a root",
     _mutation_a_hash_comment_hides_a_module_call, _LOCKED),
    ("a `/* */` comment hides a module call, promoting the module to a root",
     _mutation_a_block_comment_hides_a_module_call, _LOCKED),
    ("a commented-out module call names a real root",
     _mutation_a_commented_out_module_call_names_a_real_root, set()),
    ("a root calls a registry module", _mutation_a_root_calls_a_registry_module, set()),
)


class _TreeTestCase(unittest.TestCase):
    """Each test gets a private, writable copy of the tree to mutate."""

    def copy(self):
        directory = Path(tempfile.mkdtemp(prefix="cna-tf-toolchain-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        return _copy_tree(directory).resolve()


class TerraformToolchainMutationTests(_TreeTestCase):
    def test_an_unmutated_copy_passes_every_check(self):
        """THE CONTROL. A guard that fires on a correct tree is a failure in
        its own right, and without this a mutation's red could be the
        sandbox rather than the mutation."""
        self.assertEqual(guards.failing_checks(self.copy()), {})

    def test_each_mutation_moves_exactly_the_checks_it_should(self):
        for label, mutate, expected in MUTATIONS:
            with self.subTest(mutation=label):
                base = self.copy()
                mutate(base)
                observed = guards.failing_checks(base)
                self.assertEqual(
                    set(observed),
                    expected,
                    "%s: expected %s to fail, got %s"
                    % (label, sorted(expected) or "nothing", observed),
                )

    def test_every_check_is_exercised_by_at_least_one_mutation(self):
        """A check nothing can break is a check nothing is testing."""
        covered = set()
        for _label, _mutate, expected in MUTATIONS:
            covered |= expected
        self.assertEqual(covered, set(guards.TERRAFORM_TOOLCHAIN_CHECKS))

    def test_a_check_that_stops_firing_is_caught(self):
        """The harness must notice a neutered rule, not just a deleted one."""
        base = self.copy()
        _mutation_a_call_site_passes_a_version_of_its_own(base)
        self.assertEqual(set(guards.failing_checks(base)), {"call_sites_pass_nothing"})
        original = guards.TERRAFORM_TOOLCHAIN_CHECKS["call_sites_pass_nothing"]
        guards.TERRAFORM_TOOLCHAIN_CHECKS["call_sites_pass_nothing"] = lambda _base: []
        self.addCleanup(
            guards.TERRAFORM_TOOLCHAIN_CHECKS.__setitem__,
            "call_sites_pass_nothing",
            original,
        )
        self.assertEqual(set(guards.failing_checks(base)), set())


class FailureIsThroughTheNamedAssertionTests(_TreeTestCase):
    """Red is not enough: the check must fail for the reason claimed."""

    def test_the_direct_call_case_names_the_file_and_the_action(self):
        base = self.copy()
        _mutation_a_workflow_calls_the_upstream_action_directly(base)
        problems = guards.check_nothing_calls_the_upstream_action_directly(base)
        self.assertTrue(any("300-validate.yml" in line for line in problems), problems)
        self.assertTrue(any(guards.SETUP_TERRAFORM in line for line in problems), problems)

    def test_the_range_case_says_it_is_not_an_exact_version(self):
        base = self.copy()
        _mutation_the_composite_pins_a_range(base)
        problems = guards.check_the_composite_pins_an_exact_version(base)
        self.assertTrue(any("exact x.y.z" in line for line in problems), problems)

    def test_the_missing_checkout_case_says_so(self):
        base = self.copy()
        _mutation_a_call_site_loses_its_checkout(base)
        problems = guards.check_every_call_site_passes_nothing(base)
        self.assertTrue(any("actions/checkout" in line for line in problems), problems)

    def test_the_hidden_module_case_names_the_module_as_a_root(self):
        base = self.copy()
        _mutation_a_hash_comment_hides_a_module_call(base)
        problems = guards.check_every_root_has_a_usable_lock_file(base)
        self.assertTrue(
            any("modules/observability" in line for line in problems), problems
        )


class SandboxFixtureTests(unittest.TestCase):
    def test_the_sandbox_workflow_takes_a_number_that_exists(self):
        """Otherwise this file is itself a stale workflow reference, and the
        guard that says so would have to be weakened to accept it."""
        self.assertIn(
            SANDBOX_WORKFLOW.split("-", 1)[0], guards.existing_workflow_numbers()
        )

    def test_the_composite_path_is_the_one_the_guards_use(self):
        self.assertTrue(ROOT.joinpath(*guards.COMPOSITE_PARTS).is_file(), COMPOSITE)


class LineEndingAgnosticTests(_TreeTestCase):
    """The trap the Azure sibling hit: a guard that passes on CRLF and fails
    on `ubuntu-latest`. The index is LF; this machine's working tree is CRLF.
    """

    def test_an_all_lf_tree_passes(self):
        base = self.copy()
        _rewrite_all(base, "\n")
        self.assertEqual(guards.failing_checks(base), {})

    def test_an_all_crlf_tree_passes(self):
        base = self.copy()
        _rewrite_all(base, "\r\n")
        self.assertEqual(guards.failing_checks(base), {})

    def test_every_mutation_behaves_the_same_under_either_ending(self):
        for newline in ("\n", "\r\n"):
            for label, mutate, expected in MUTATIONS:
                with self.subTest(newline=repr(newline), mutation=label):
                    base = self.copy()
                    _rewrite_all(base, newline)
                    mutate(base)
                    self.assertEqual(set(guards.failing_checks(base)), expected, label)


if __name__ == "__main__":
    unittest.main()
