"""Offline tests of workflow files and the shell bodies of their safety assertions."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
TERRAFORM = ROOT / "infra" / "terraform"
WORKER = re.compile(r"\bworker", re.IGNORECASE)
RETIRED_LOG_GROUP = "module.observability.aws_cloudwatch_log_group.worker"

APP_TOKEN_ACTION = "actions/create-github-app-token@"
CHECKOUT_ACTION = re.compile(r"actions/checkout@([0-9a-f]{40})")
# A step whose shell reads a file out of the checkout needs the checkout.
WORKSPACE_READ = re.compile(r"\$GITHUB_WORKSPACE|(?<![\w/.-])scripts/[\w.-]+/")
# A credential on a command line is visible in /proc/<pid>/cmdline to every
# process in the job; CLAUDE.md forbids it. Both forms below put one there.
# The `(` lets the guard see a header built inside a bash array: H=(-H "...").
CURL_HEADER_ARGUMENT = re.compile(r"(?:^|[\s(])(?:-H|--header)\s+[\"']?Authorization:")
CURL_USER_ARGUMENT = re.compile(r"(?:^|[\s(])(?:-u|--user)\s+[\"']?[^\s\"']*\$")
# `RE_NAME='...'` declarations inside a workflow's shell body.
SHELL_PATTERN_DECLARATION = re.compile(r"^\s*(RE_[A-Z0-9_]+)=(.+)$", re.MULTILINE)
INTERPOLATED_NAMESPACE = "${DOCKERHUB_NAMESPACE}"


def github_output(text):
    """Parse a $GITHUB_OUTPUT file the way the Actions runner does.

    Two forms are legal and 230 writes the second: `KEY=VALUE` on one line, and
    a heredoc `KEY<<DELIMITER` whose value runs until a line equal to DELIMITER.
    230's `emit` helper uses the heredoc with a random delimiter so a value can
    neither forge a second key nor close its own block (AWS ARCH-15); a parser
    that only understood `KEY=VALUE` would read the delimiter line as a key and
    miss the value entirely, which is how this parser came to exist.
    """
    values = {}
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if not line:
            continue
        if "<<" in line and ("=" not in line or line.index("<<") < line.index("=")):
            key, delimiter = line.split("<<", 1)
            body = []
            while index < len(lines) and lines[index] != delimiter:
                body.append(lines[index])
                index += 1
            if index >= len(lines):
                raise AssertionError(f"heredoc for {key!r} is never closed by {delimiter!r}")
            index += 1
            values[key] = "\n".join(body)
        elif "=" in line:
            key, value = line.split("=", 1)
            values[key] = value
        else:
            raise AssertionError(f"line is neither KEY=VALUE nor KEY<<DELIMITER: {line!r}")
    return values


def top_level_alternatives(pattern):
    """Split an ERE on its top-level `|`, leaving groups and classes intact."""
    parts, depth, current = [], 0, ""
    for character in pattern:
        if character in "([":
            depth += 1
        elif character in ")]":
            depth -= 1
        if character == "|" and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += character
    parts.append(current)
    return parts


def step_scripts(workflow):
    """Every shell body in a parsed workflow, as (job, step name, script)."""
    for job_name, job in (workflow.get("jobs") or {}).items():
        for step in job.get("steps") or []:
            if "run" in step:
                yield job_name, step.get("name", step.get("id", "")), step["run"]


class _NoDuplicateKeysLoader(yaml.SafeLoader):
    """SafeLoader that records a repeated mapping key instead of silently keeping the last."""

    duplicates: list

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                self.duplicates.append((key, key_node.start_mark.line + 1))
            seen.add(key)
        return super().construct_mapping(node, deep)


def duplicate_keys(text):
    loader = _NoDuplicateKeysLoader(text)
    loader.duplicates = []
    try:
        loader.get_single_data()
    finally:
        loader.dispose()
    return loader.duplicates


class WorkflowRegressionTests(unittest.TestCase):
    def test_workflow_files_have_no_duplicate_keys(self):
        # GitHub rejects a workflow whose mapping repeats a key: the whole file is
        # invalid, every push fails and the workflow cannot be dispatched.
        files = sorted(WORKFLOWS.glob("*.yml"))
        self.assertTrue(files)
        for path in files:
            with self.subTest(workflow=path.name):
                self.assertEqual(duplicate_keys(path.read_text(encoding="utf-8")), [])

    def test_duplicate_key_detector_catches_a_repeat(self):
        self.assertEqual(duplicate_keys("env:\n  A: 1\n  B: 2\n  A: 3\n"), [("A", 4)])
        self.assertEqual(duplicate_keys("env:\n  A: 1\n  B: 2\n"), [])

    def test_preflight_secret_punctuation_and_placeholder_rejection(self):
        workflow = (WORKFLOWS / "100-validate-prereqs.yml").read_text(encoding="utf-8")
        body = workflow.split("          check_secret() {", 1)[1].split("\n          }", 1)[0]
        function = "check_secret() {" + body + "\n}\n"
        cases = (
            ("synthetic<test>only", 0),
            ("PLACEHOLDER", 1),
            ("Change-Me", 1),
            ("replace_me", 1),
            ("", 1),
        )
        with tempfile.TemporaryDirectory() as directory:
            for value, expected in cases:
                with self.subTest(value=value):
                    result = subprocess.run(
                        ["bash", "-e", "-c", function + 'FAILED=0; check_secret fixture "$FIXTURE"; exit "$FAILED"'],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        env={**os.environ, "FIXTURE": value, "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary")},
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)

    def test_upstream_source_validation_accepts_only_the_core_signing_identity(self):
        # 230 runs this before any App token is requested: a wrong owner/repo/identity
        # variable must stop the run, not reach the token request or a deploy.
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        steps = workflow["jobs"]["detect"]["steps"]
        names = [step.get("name", "") for step in steps]
        index = next(n for n, name in enumerate(names) if name.startswith("Validate upstream source"))
        token = next(n for n, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/create-github-app-token@"))
        self.assertLess(index, token, "validation must run before the App token is requested")
        self.assertNotIn("if", steps[index], "validation must run on every trigger, including repository_dispatch")
        script = steps[index]["run"]

        def identity(owner, repo):
            return f"https://github.com/{owner}/{repo}/.github/workflows/200-build-images.yml@refs/heads/main"

        good = identity("acme-core", "cna-core")
        owner39 = "a" * 39
        cases = (
            ("acme-core", "cna-core", good, 0),
            ("a", "cna-core", identity("a", "cna-core"), 0),
            (owner39, "cna-core", identity(owner39, "cna-core"), 0),
            (owner39 + "a", "cna-core", identity(owner39 + "a", "cna-core"), 1),
            ("acme-core", "cna-core", good.replace("@refs/heads/main", "@refs/heads/dev"), 1),
            ("acme-core", "cna-core", good.replace("200-build", "999-build"), 1),
            ("acme-core", "cna-core", good.replace("acme-core/cna-core", "other/cna-core"), 1),
            ("acme-core", "cna-core", "", 1),
            ("", "cna-core", good, 1),
            ("acme-core", "", good, 1),
            ("-acme", "cna-core", good, 1),
            ("acme-", "cna-core", good, 1),
            ("acme-core", "..", identity("acme-core", ".."), 1),
            ("acme-core", ".", identity("acme-core", "."), 1),
            ("acme-core", "cna core", identity("acme-core", "cna core"), 1),
            ("ok\nzz", "cna-core", identity("ok\nzz", "cna-core"), 1),
            ("acme-core", "r\nbad repo", identity("acme-core", "r\nbad repo"), 1),
        )
        for owner, repo, ident, expected in cases:
            with self.subTest(owner=owner, repo=repo, identity=ident):
                result = subprocess.run(
                    ["bash", "-e", "-o", "pipefail", "-c", script],
                    capture_output=True,
                    text=True,
                    timeout=10,
                    env={
                        **os.environ,
                        "CORE_OWNER": owner,
                        "CORE_REPO": repo,
                        "IMAGE_SIGNING_IDENTITY": ident,
                    },
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_app_tokens_narrow_their_permissions(self):
        # AWS ARCH-21: without a `permission-*` input create-github-app-token
        # mints a token holding every permission the App installation has, for
        # the whole job — in 210 and 330 that job also holds the AWS session.
        # Today no call site needs a write: 230 reads one file from the core,
        # and 210/330 only configure a `github` provider that owns nothing.
        found = 0
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, job in (workflow.get("jobs") or {}).items():
                for step in job.get("steps") or []:
                    if not str(step.get("uses", "")).startswith(APP_TOKEN_ACTION):
                        continue
                    found += 1
                    with self.subTest(workflow=path.name, job=job_name, step=step.get("name", "")):
                        inputs = step.get("with") or {}
                        granted = {
                            key: value
                            for key, value in inputs.items()
                            if key.startswith("permission-")
                        }
                        self.assertTrue(
                            granted,
                            "declare the permissions this token needs; the default is all of them",
                        )
                        self.assertEqual(
                            sorted({str(value) for value in granted.values()}),
                            ["read"],
                            f"{granted} grants a write: say in a comment why the step needs it "
                            "before relaxing this guard",
                        )
        self.assertGreaterEqual(found, 4)

    def test_no_workflow_puts_a_credential_on_a_curl_command_line(self):
        # AWS ARCH-22: argv is readable by every process in the job through
        # /proc. Credentials reach curl through a config file instead.
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, step_name, script in step_scripts(workflow):
                for number, line in enumerate(script.splitlines(), 1):
                    if line.lstrip().startswith("#"):
                        continue
                    where = f"{path.name} / {job_name} / {step_name} line {number}"
                    with self.subTest(where=where):
                        self.assertIsNone(CURL_HEADER_ARGUMENT.search(line), line.strip())
                        self.assertIsNone(CURL_USER_ARGUMENT.search(line), line.strip())

    def test_app_tokens_are_scoped_to_one_repository(self):
        # An unscoped App token spans every repository the App is installed on.
        # 230 deliberately targets the upstream core repository; every other
        # token must name its repository. Checked per step on the parsed `with:`.
        found = 0
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, job in (workflow.get("jobs") or {}).items():
                for step in job.get("steps") or []:
                    if not str(step.get("uses", "")).startswith("actions/create-github-app-token@"):
                        continue
                    found += 1
                    with self.subTest(workflow=path.name, job=job_name):
                        self.assertTrue(str((step.get("with") or {}).get("repositories", "")).strip())
        self.assertGreaterEqual(found, 4)


class WorkspaceCheckoutTests(unittest.TestCase):
    """AWS ARCH-16: a job that reads the checkout must check the repository out."""

    def test_every_job_that_reads_the_workspace_checks_it_out_first(self):
        pins = set()
        checked = 0
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, job in (workflow.get("jobs") or {}).items():
                seen_checkout = False
                for step in job.get("steps") or []:
                    pin = CHECKOUT_ACTION.search(str(step.get("uses", "")))
                    if pin:
                        seen_checkout = True
                        pins.add(pin.group(1))
                        continue
                    script = step.get("run")
                    if not script or not WORKSPACE_READ.search(script):
                        continue
                    checked += 1
                    with self.subTest(workflow=path.name, job=job_name, step=step.get("name", "")):
                        self.assertTrue(
                            seen_checkout,
                            "this step reads a file from the checkout, but no "
                            "actions/checkout step runs before it in this job",
                        )
        self.assertTrue(checked)
        # One pin for the whole repository: a second one is an unreviewed bump.
        self.assertEqual(len(pins), 1, sorted(pins))


class ManifestValueInjectionTests(unittest.TestCase):
    """AWS ARCH-15: no value out of the core's manifest may forge a workflow key."""

    #: The environments the compare step loops over when it emits per-environment outputs.
    LOOPED_ENVIRONMENTS = ("dev", "prod")
    #: The per-environment output suffixes that loop writes.
    LOOPED_SUFFIXES = ("_behind", "_ai_mode")
    #: The outputs written once, by name.
    DIRECT_OUTPUTS = (
        "sha_tag",
        "api_image",
        "web_image",
        "migrator_image",
        "source_repo",
        "source_run_id",
    )

    def setUp(self):
        self.workflow = yaml.safe_load(
            (WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8")
        )
        self.script = next(
            step for step in self.workflow["jobs"]["detect"]["steps"] if step.get("id") == "compare"
        )["run"]
        self.code = [
            line for line in self.script.splitlines() if not line.lstrip().startswith("#")
        ]

    def test_manifest_values_are_matched_whole_not_line_by_line(self):
        # `printf '%s' "$V" | grep -Eq '^...$'` matches one LINE: a value whose
        # first line is well formed passed, carrying its remaining lines into
        # $GITHUB_OUTPUT as extra keys. Bash's [[ =~ ]] matches the whole value.
        code = "\n".join(self.code)
        self.assertNotIn("grep -Eq", code)
        self.assertNotIn("grep -q", code)
        self.assertIn('if [[ ! "$VALUE" =~ $PATTERN ]]; then', code)

    def test_every_workflow_file_write_in_the_compare_step_goes_through_emit(self):
        writes = [
            line.strip()
            for line in self.code
            if "GITHUB_OUTPUT" in line or "GITHUB_ENV" in line
        ]
        self.assertTrue(writes)
        for line in writes:
            with self.subTest(line=line):
                self.assertTrue(line.startswith('emit "$GITHUB_OUTPUT"'), line)
        for key in self.DIRECT_OUTPUTS:
            with self.subTest(key=key):
                self.assertIn(f'emit "$GITHUB_OUTPUT" {key}', self.script)
        for suffix in self.LOOPED_SUFFIXES:
            with self.subTest(key=suffix):
                self.assertIn(f'emit "$GITHUB_OUTPUT" "${{ENV_NAME}}{suffix}"', self.script)
        loop = "for ENV_NAME in " + " ".join(self.LOOPED_ENVIRONMENTS) + "; do"
        self.assertIn(loop, self.script)
        # Every declared job output is written, and nothing else is.
        emitted = {
            *self.DIRECT_OUTPUTS,
            *(
                environment + suffix
                for environment in self.LOOPED_ENVIRONMENTS
                for suffix in self.LOOPED_SUFFIXES
            ),
        }
        self.assertEqual(emitted, set(self.workflow["jobs"]["detect"]["outputs"]))
        self.assertEqual(len(writes), len(self.DIRECT_OUTPUTS) + len(self.LOOPED_SUFFIXES))

    def test_emit_refuses_a_line_break_and_writes_a_random_delimited_heredoc(self):
        self.assertIn("*$'\\n'* | *$'\\r'*", self.script)
        self.assertIn("refusing to write it to a workflow file", self.script)
        self.assertIn('DELIMITER="cna_$(openssl rand -hex 16)"', self.script)
        self.assertIn(
            """printf '%s<<%s\\n%s\\n%s\\n' "$KEY" "$DELIMITER" "$VALUE" "$DELIMITER" >> "$FILE\"""",
            self.script,
        )

    def test_every_expected_form_is_declared_once_and_anchored_end_to_end(self):
        code = "\n".join(self.code)
        declared = {}
        for name, raw in SHELL_PATTERN_DECLARATION.findall(code):
            self.assertNotIn(name, declared, f"{name} is declared twice")
            declared[name] = raw.strip().strip('"').strip("'")
        self.assertTrue(declared, "the expected forms must be declared, not spelled out inline")
        # The one shell variable a pattern may interpolate is the namespace,
        # and only after it has been matched against its own declared form.
        namespace_check = 'if [[ ! "$DOCKERHUB_NAMESPACE" =~ $RE_NAMESPACE ]]; then'
        self.assertIn(namespace_check, code)
        interpolating = [
            index
            for index, line in enumerate(self.code)
            if SHELL_PATTERN_DECLARATION.match(line) and INTERPOLATED_NAMESPACE in line
        ]
        self.assertTrue(interpolating)
        self.assertLess(
            next(index for index, line in enumerate(self.code) if namespace_check in line),
            min(interpolating),
            "the namespace must be validated before a pattern interpolates it",
        )
        for name, pattern in declared.items():
            with self.subTest(pattern=name):
                resolved = pattern.replace(INTERPOLATED_NAMESPACE, "namespace")
                for other, value in declared.items():
                    resolved = resolved.replace(
                        "${" + other + "}", value.replace(INTERPOLATED_NAMESPACE, "namespace")
                    )
                self.assertNotIn("${", resolved, "unresolved reference in a pattern")
                for branch in top_level_alternatives(resolved):
                    self.assertTrue(branch.startswith("^"), branch)
                    self.assertTrue(branch.endswith("$"), branch)
        # Every emit call must name one of the declared forms; no call site
        # spells a pattern out again (CLAUDE.md: never hardcode at a call site).
        used = re.findall(r'emit "\$GITHUB_OUTPUT"[^\n]*"(\$RE_[A-Z0-9_]+)"\s*$', self.script, re.MULTILINE)
        self.assertTrue(used)
        for reference in used:
            with self.subTest(reference=reference):
                self.assertIn(reference.lstrip("$"), declared)


class ServiceConnectOrderingTests(unittest.TestCase):
    def terraform_resource_body(self, resource_type, resource_name):
        text = (TERRAFORM / "modules" / "compute" / "main.tf").read_text(encoding="utf-8")
        marker = f'resource "{resource_type}" "{resource_name}" {{'
        start = text.index(marker) + len(marker)
        depth = 1
        for index in range(start, len(text)):
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
                if depth == 0:
                    return text[start:index]
        self.fail(f"unterminated Terraform resource {resource_type}.{resource_name}")

    def test_web_waits_for_api_service_connect_registration(self):
        api = self.terraform_resource_body("aws_ecs_service", "api")
        web = self.terraform_resource_body("aws_ecs_service", "web")

        self.assertRegex(api, r"(?m)^\s*wait_for_steady_state\s*=\s*true\s*$")
        depends_on = re.search(r"depends_on\s*=\s*\[(.*?)\]", web, re.DOTALL)
        self.assertIsNotNone(depends_on, "web service must explicitly depend on the API service")
        self.assertIn("aws_ecs_service.api", depends_on.group(1))


class BedrockRuntimeContractTests(unittest.TestCase):
    def test_workload_uses_application_profile_as_primary_bedrock_model_id(self):
        for environment in ("dev", "prod"):
            with self.subTest(environment=environment):
                text = (
                    TERRAFORM / "environments" / environment / "workload" / "locals.tf"
                ).read_text(encoding="utf-8")
                self.assertIn(
                    "CNA_BEDROCK_MODEL_ID              = "
                    "local.bedrock_inference_profile_arn != null "
                    "? local.bedrock_inference_profile_arn : "
                    "one(module.ai[*].chat_model_arn)",
                    text,
                )
                self.assertIn(
                    "CNA_BEDROCK_INFERENCE_PROFILE_ARN = "
                    "local.bedrock_inference_profile_arn != null "
                    "? local.bedrock_inference_profile_arn : \"\"",
                    text,
                )


class RetiredWorkerTests(unittest.TestCase):
    """The cna-worker image is retired (core REVIEW.md R-016); nothing may deploy one again."""

    def test_deploy_wakes_every_service_without_asserting_replica_counts_during_verify(self):
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        roll = next(
            step["run"]
            for step in workflow["jobs"]["apply"]["steps"]
            if step.get("name") == "Roll ECS services to pick up updated secrets"
        )
        services = ("web", "api")
        for service in services:
            self.assertIn(f'"${{NAME_PREFIX}}-{service}"', roll)
        self.assertIn('if [ "$DESIRED" = "0" ]; then', roll)
        self.assertIn("--desired-count 1 --force-new-deployment", roll)
        self.assertIn(
            'aws ecs wait services-stable --cluster "$CLUSTER" --services '
            '"${NAME_PREFIX}-web" "${NAME_PREFIX}-api"',
            roll,
        )

        verify_scripts = "\n".join(
            step["run"] for step in workflow["jobs"]["verify"]["steps"] if "run" in step
        )
        self.assertNotIn("desiredCount", verify_scripts)
        self.assertNotIn("runningCount", verify_scripts)
        self.assertIsNone(WORKER.search(verify_scripts))

    def compare_step(self):
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        return next(step for step in workflow["jobs"]["detect"]["steps"] if step.get("id") == "compare")["run"]

    def test_image_update_guard_does_not_require_a_worker_image(self):
        # The core's manifest has carried no images.worker since R-016; a guard
        # that requires it fails every 230 run at the detect step.
        script = self.compare_step()
        guard = next(line for line in script.splitlines() if "jq -e" in line and ".sha_tag" in line)
        self.assertNotIn("worker", guard)
        self.assertIsNone(WORKER.search(script), "230's compare step must not read, loop over or emit a worker image")
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        self.assertNotIn("worker_image", workflow["jobs"]["detect"]["outputs"])
        self.assertNotIn("worker_image", workflow["jobs"]["update-dev"]["with"])

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_image_update_accepts_a_manifest_with_or_without_worker(self):
        def image(role):
            return f"docker.io/example/cna:{role}-sha-abcdef1"

        def digest(digit):
            return f"docker.io/example/cna@sha256:{digit * 64}"

        current = {
            "sha_tag": "sha-abcdef1",
            "run_id": "1",
            "images": {"api": image("api"), "web": image("web"), "migrator": image("migrator")},
            "digests": {"api": digest("1"), "web": digest("2"), "migrator": digest("3")},
        }
        # Manifests built before core R-016 still carry the worker.
        legacy = json.loads(json.dumps(current))
        legacy["images"]["worker"] = image("worker")
        legacy["digests"]["worker"] = digest("4")
        no_web = json.loads(json.dumps(current))
        del no_web["images"]["web"]
        script = self.compare_step()
        self.assertIn("M=/tmp/latest-build.json", script)
        for label, manifest, expected in (("current", current, 0), ("legacy", legacy, 0), ("no web", no_web, 1)):
            with self.subTest(manifest=label), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "latest-build.json"
                path.write_text(json.dumps(manifest), encoding="utf-8")
                output = Path(directory) / "output"
                result = subprocess.run(
                    ["bash", "-e", "-o", "pipefail", "-c", script.replace("M=/tmp/latest-build.json", f"M='{path.as_posix()}'")],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    cwd=directory,
                    env={
                        **os.environ,
                        "CORE_OWNER": "acme-core",
                        "CORE_REPO": "cna-core",
                        "DOCKERHUB_NAMESPACE": "example",
                        "FORCE": "false",
                        "GITHUB_OUTPUT": str(output),
                    },
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                if expected == 0:
                    outputs = github_output(output.read_text(encoding="utf-8"))
                    self.assertEqual(outputs["api_image"], image("api") + "@sha256:" + "1" * 64)
                    self.assertEqual(outputs["web_image"], image("web") + "@sha256:" + "2" * 64)
                    self.assertEqual(outputs["migrator_image"], image("migrator") + "@sha256:" + "3" * 64)
                    self.assertNotIn("worker_image", outputs)

    def test_no_workflow_script_or_template_references_a_worker(self):
        paths = [
            *sorted(WORKFLOWS.glob("*.yml")),
            *sorted((ROOT / ".github" / "ISSUE_TEMPLATE").glob("*")),
            *sorted((ROOT / "scripts" / "ci").glob("*.sh")),
        ]
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                hits = [n for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1) if WORKER.search(line)]
                self.assertEqual(hits, [])

    def test_terraform_declares_no_worker_except_the_log_group_removal(self):
        # The only worker left in Terraform is the `removed` block that takes the
        # log group out of state without deleting it (comments around it aside).
        files = [path for path in sorted(TERRAFORM.rglob("*.tf")) if ".terraform" not in path.parts]
        self.assertTrue(files)
        for path in files:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                    stripped = line.strip()
                    if not WORKER.search(stripped) or stripped.startswith("#"):
                        continue
                    self.assertEqual(stripped, f"from = {RETIRED_LOG_GROUP}", f"line {number}")

    def test_each_workload_root_forgets_the_worker_log_group_without_destroying_it(self):
        # refuse_destructive_plan.py protects aws_cloudwatch_log_group: without
        # `destroy = false` the plan would delete it and every apply would refuse.
        pattern = re.compile(
            r"removed\s*\{\s*from\s*=\s*" + re.escape(RETIRED_LOG_GROUP) + r"\s*lifecycle\s*\{\s*destroy\s*=\s*false\s*\}\s*\}"
        )
        for environment in ("dev", "prod"):
            with self.subTest(environment=environment):
                text = (TERRAFORM / "environments" / environment / "workload" / "main.tf").read_text(encoding="utf-8")
                self.assertEqual(len(pattern.findall(text)), 1)


if __name__ == "__main__":
    unittest.main()
