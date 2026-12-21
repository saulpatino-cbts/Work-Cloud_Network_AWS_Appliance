"""AWS #156: the live Service Connect TLS check after every 210 apply.

Three layers, each against the real file it guards:

  * the recorder (`record_service_connect_tls_evidence.py`) fed canned
    DescribeServices JSON -- TLS present and matching is `passed`; TLS absent,
    another CA, or Service Connect gone from the PRIMARY deployment is
    `failed`; an API error, an empty answer or a shape it does not know is
    `unreadable`; TLS declined by variable is `not_applicable`;
  * the shared evaluator (`evaluate_deployment_evidence.py`, unchanged) run on a
    manifest carrying each verdict, proving `unreadable` and `failed` withhold
    `healthy` without any shared-file edit;
  * `210-deploy.yml` -- the step exists in the apply job after the apply and the
    service roll, always runs, reads every expected value from the
    `service_connect_tls` Terraform output, and its real shell body produces the
    right verdict with stub `terraform` / `aws` on PATH.
"""

import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_workflow_regressions as twr  # noqa: E402
import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / "scripts" / "ci"
RECORDER = CI / "record_service_connect_tls_evidence.py"
EVALUATOR = CI / "evaluate_deployment_evidence.py"
WORKFLOW = ROOT / ".github" / "workflows" / "210-deploy.yml"
TERRAFORM = ROOT / "infra" / "terraform"
STEP_NAME = "Verify Service Connect TLS on the live services"
CHECK = "service_connect_tls"

#: Synthetic, not any real account: 12 zeros and an obviously fake CA id.
CA = "arn:aws:acm-pca:us-east-1:000000000000:certificate-authority/00000000-aaaa-bbbb-cccc-000000000000"
OTHER_CA = "arn:aws:acm-pca:us-east-1:000000000000:certificate-authority/11111111-aaaa-bbbb-cccc-111111111111"
SERVICE = "cna-dev-use1-api"


def _load_recorder():
    spec = importlib.util.spec_from_file_location("record_sc_tls", RECORDER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


rec = _load_recorder()


def expected(enabled=True, ca=CA, names=(SERVICE,)):
    return json.dumps({"enabled": enabled, "ca_arn": ca if enabled else None,
                       "service_names": list(names) if enabled else []})


def endpoint(tls="default", port="api"):
    body = {"portName": port, "discoveryName": port,
            "clientAliases": [{"port": 8000, "dnsName": port}]}
    if tls == "default":
        body["tls"] = {"issuerCertificateAuthority": {"awsPcaAuthorityArn": CA},
                       "roleArn": "arn:aws:iam::000000000000:role/cna-dev-use1-sc-tls"}
    elif tls is not None:
        body["tls"] = tls
    return body


def describe(endpoints="default", sc="default", deployments=None, name=SERVICE, failures=(),
             older=()):
    if sc == "default":
        sc = {"enabled": True, "namespace": "arn:aws:servicediscovery:...",
              "services": [endpoint()] if endpoints == "default" else endpoints}
    primary = {"id": "ecs-svc/1", "status": "PRIMARY", "taskDefinition": "td:2"}
    if sc is not None:
        primary["serviceConnectConfiguration"] = sc
    if deployments is None:
        # A settled service: the PRIMARY is the only deployment. `older` adds
        # deployments still being replaced, i.e. a rollout in flight.
        deployments = [primary, *older]
    return json.dumps({"services": [{"serviceName": name, "status": "ACTIVE",
                                     "deployments": deployments}],
                       "failures": list(failures)})


def plaintext_active(running=2, pending=0):
    """An older deployment still being replaced, from before TLS was on."""
    return {"id": "ecs-svc/0", "status": "ACTIVE", "taskDefinition": "td:1",
            "runningCount": running, "pendingCount": pending,
            "serviceConnectConfiguration": {"enabled": True,
                                            "services": [endpoint(tls=None)]}}


def verdict(describe_raw, describe_exit="0", expected_raw=None, expected_exit="0"):
    state, _ = rec.evaluate({
        "SC_TLS_EXPECTED": expected() if expected_raw is None else expected_raw,
        "SC_TLS_EXPECTED_EXIT": expected_exit,
        "SC_TLS_DESCRIBE_RAW": describe_raw,
        "SC_TLS_DESCRIBE_EXIT": describe_exit,
    })
    return state


class MixedRolloutTests(unittest.TestCase):
    """#196 review: the services-stable waiter only warns on timeout, so a TLS
    PRIMARY can coexist with an older deployment whose tasks have no TLS."""

    def test_a_tls_primary_beside_a_plaintext_active_deployment_is_unreadable(self):
        state, messages = rec.evaluate({
            "SC_TLS_EXPECTED": expected(), "SC_TLS_EXPECTED_EXIT": "0",
            "SC_TLS_DESCRIBE_RAW": describe(older=[plaintext_active()]),
            "SC_TLS_DESCRIBE_EXIT": "0",
        })
        self.assertEqual(state, "unreadable")
        self.assertIn("1 other deployment(s) are still listed (ACTIVE)", " ".join(messages))
        self.assertIn("not a pass", " ".join(messages))

    def test_any_second_deployment_is_unreadable_whatever_its_counts_or_tls(self):
        tls_active = {"status": "ACTIVE", "runningCount": 1, "serviceConnectConfiguration": {
            "enabled": True, "services": [endpoint()]}}
        cases = {
            "older deployment also has TLS": [tls_active],
            "no task running yet, one pending": [plaintext_active(running=0, pending=1)],
            "no task running or pending": [plaintext_active(running=0, pending=0)],
            "counts not returned (the 210 --query drops them)": [
                {"status": "ACTIVE", "serviceConnectConfiguration": None}],
            "an INACTIVE entry still listed": [{"status": "INACTIVE"}],
            "two older deployments": [plaintext_active(), plaintext_active()],
        }
        for label, older in cases.items():
            with self.subTest(label):
                self.assertEqual(verdict(describe(older=older)), "unreadable")

    def test_a_wrong_primary_is_failed_even_mid_rollout(self):
        raw = describe(endpoints=[endpoint(tls=None)], older=[plaintext_active()])
        self.assertEqual(verdict(raw), "failed")
        self.assertEqual(verdict(describe(sc=None, older=[plaintext_active()])), "failed")

    def test_the_settled_service_passes(self):
        self.assertEqual(verdict(describe()), "passed")


class ClassificationTests(unittest.TestCase):
    def test_tls_present_from_the_expected_ca_passes(self):
        self.assertEqual(verdict(describe()), "passed")

    def test_missing_tls_block_fails(self):
        self.assertEqual(verdict(describe(endpoints=[endpoint(tls=None)])), "failed")

    def test_another_ca_fails(self):
        other = {"issuerCertificateAuthority": {"awsPcaAuthorityArn": OTHER_CA}}
        self.assertEqual(verdict(describe(endpoints=[endpoint(tls=other)])), "failed")

    def test_tls_without_an_issuer_fails(self):
        self.assertEqual(verdict(describe(endpoints=[endpoint(tls={"roleArn": "x"})])), "failed")

    def test_one_plaintext_endpoint_among_several_fails(self):
        both = [endpoint(), endpoint(tls=None, port="admin")]
        self.assertEqual(verdict(describe(endpoints=both)), "failed")

    def test_no_service_connect_on_the_primary_deployment_fails(self):
        # The case hashicorp/aws 5.100.0 does not refresh (service.go L1417).
        self.assertEqual(verdict(describe(sc=None)), "failed")

    def test_service_connect_disabled_fails(self):
        self.assertEqual(verdict(describe(sc={"enabled": False})), "failed")

    def test_no_published_endpoint_fails(self):
        self.assertEqual(verdict(describe(endpoints=[])), "failed")

    def test_only_the_primary_deployment_is_read(self):
        primary = {"status": "PRIMARY", "serviceConnectConfiguration": {
            "enabled": True, "services": [endpoint(tls=None)]}}
        older = {"status": "ACTIVE", "serviceConnectConfiguration": {
            "enabled": True, "services": [endpoint()]}}
        self.assertEqual(verdict(describe(deployments=[older, primary])), "failed")

    def test_api_error_is_unreadable(self):
        self.assertEqual(verdict("", describe_exit="254"), "unreadable")

    def test_api_error_is_unreadable_even_with_output(self):
        self.assertEqual(verdict(describe(), describe_exit="1"), "unreadable")

    def test_empty_answer_is_unreadable(self):
        for raw in ("", "   ", "null"):
            with self.subTest(raw=raw):
                self.assertEqual(verdict(raw), "unreadable")

    def test_malformed_answers_are_unreadable(self):
        cases = {
            "not json": "{services:",
            "a list": "[]",
            "services not a list": json.dumps({"services": {}}),
            "service missing": json.dumps({"services": [], "failures": [
                {"arn": SERVICE, "reason": "MISSING"}]}),
            "no deployments": json.dumps({"services": [{"serviceName": SERVICE}]}),
            "no primary": describe(deployments=[{"status": "ACTIVE"}]),
            "two primaries": describe(deployments=[{"status": "PRIMARY"}, {"status": "PRIMARY"}]),
            "sc not an object": describe(sc=[]),
            "enabled missing": describe(sc={"services": [endpoint()]}),
            "endpoints not a list": describe(endpoints={"x": 1}),
            "endpoint not an object": describe(endpoints=["api"]),
            "tls not an object": describe(endpoints=[endpoint(tls="on")]),
        }
        for label, raw in cases.items():
            with self.subTest(label):
                self.assertEqual(verdict(raw), "unreadable")

    def test_failed_outranks_unreadable_across_services(self):
        expect = expected(names=(SERVICE, "cna-dev-use1-other"))
        raw = describe(endpoints=[endpoint(tls=None)])  # second service absent
        self.assertEqual(verdict(raw, expected_raw=expect), "failed")

    def test_a_missing_second_service_is_unreadable_not_passed(self):
        expect = expected(names=(SERVICE, "cna-dev-use1-other"))
        self.assertEqual(verdict(describe(), expected_raw=expect), "unreadable")


class ExpectationTests(unittest.TestCase):
    def test_disabled_by_variable_is_not_applicable_whatever_was_read(self):
        for raw, code in (("", "0"), ("", "255"), (describe(sc=None), "0")):
            with self.subTest(raw=raw[:20], code=code):
                self.assertEqual(
                    verdict(raw, describe_exit=code, expected_raw=expected(enabled=False)),
                    "not_applicable",
                )

    def test_an_unreadable_expectation_is_unreadable_even_if_the_service_matches(self):
        cases = {
            "output failed": (expected(), "1"),
            "output empty": ("", "0"),
            "output not an object": ("[]", "0"),
            "enabled missing": (json.dumps({"ca_arn": CA, "service_names": [SERVICE]}), "0"),
            "enabled a string": (json.dumps({"enabled": "true", "ca_arn": CA,
                                             "service_names": [SERVICE]}), "0"),
            "ca null": (json.dumps({"enabled": True, "ca_arn": None,
                                    "service_names": [SERVICE]}), "0"),
            "no services": (json.dumps({"enabled": True, "ca_arn": CA,
                                        "service_names": []}), "0"),
            "blank service": (json.dumps({"enabled": True, "ca_arn": CA,
                                          "service_names": [" "]}), "0"),
        }
        for label, (raw, code) in cases.items():
            with self.subTest(label):
                self.assertEqual(
                    verdict(describe(), expected_raw=raw, expected_exit=code), "unreadable"
                )

    def test_services_to_read(self):
        env = {"SC_TLS_EXPECTED": expected(), "SC_TLS_EXPECTED_EXIT": "0"}
        self.assertEqual(rec.services_to_read(env), [SERVICE])
        env["SC_TLS_EXPECTED"] = expected(enabled=False)
        self.assertEqual(rec.services_to_read(env), [])
        env["SC_TLS_EXPECTED_EXIT"] = "1"
        self.assertEqual(rec.services_to_read(env), [])


def _manifest(directory, checks):
    path = Path(directory) / "deployment-manifest.json"
    path.write_text(json.dumps({"validation_checks": checks}), encoding="utf-8")
    return path


class RecorderAndEvaluatorTests(unittest.TestCase):
    """The verdict reaches the manifest and the unchanged evaluator acts on it."""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)

    def _record(self, describe_raw, describe_exit="0", expected_raw=None):
        manifest = _manifest(self.dir, {"terraform_apply": "passed", CHECK: "pending"})
        env = {**os.environ, "MANIFEST_PATH": str(manifest),
               "SC_TLS_EXPECTED": expected() if expected_raw is None else expected_raw,
               "SC_TLS_EXPECTED_EXIT": "0", "SC_TLS_DESCRIBE_RAW": describe_raw,
               "SC_TLS_DESCRIBE_EXIT": describe_exit}
        result = subprocess.run([sys.executable, str(RECORDER)], env=env,
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return manifest, json.loads(manifest.read_text(encoding="utf-8")), result.stdout

    def _evaluate(self, manifest):
        verification = Path(self.dir) / "verification"
        verification.mkdir(exist_ok=True)
        (verification / "external-health.json").write_text(json.dumps(
            {"value": [{"timeseries": [{"data": [{"average": 100.0}]}]}]}), encoding="utf-8")
        (verification / "staged-promotion.json").write_text("{}", encoding="utf-8")
        env = {**os.environ, "MANIFEST_PATH": str(manifest),
               "VERIFICATION_DIR": str(verification)}
        result = subprocess.run([sys.executable, str(EVALUATOR)], env=env,
                                capture_output=True, text=True, timeout=60)
        return result.returncode, json.loads(manifest.read_text(encoding="utf-8"))

    def test_each_verdict_is_recorded_and_judged(self):
        cases = (
            ("passed", describe(), "0", None, 0, "healthy"),
            ("failed", describe(endpoints=[endpoint(tls=None)]), "0", None, 1, "unverified"),
            ("unreadable", "", "254", None, 1, "unverified"),
            # #196 review: a rollout still in flight is not healthy.
            ("unreadable", describe(older=[plaintext_active()]), "0", None, 1, "unverified"),
            ("not_applicable", "", "0", expected(enabled=False), 0, "healthy"),
        )
        for state, raw, code, exp, eval_exit, health in cases:
            with self.subTest(state):
                manifest, data, stdout = self._record(raw, code, exp)
                self.assertEqual(data["validation_checks"][CHECK], state)
                if state in ("failed", "unreadable"):
                    self.assertIn("::error::", stdout)
                exit_code, judged = self._evaluate(manifest)
                self.assertEqual(exit_code, eval_exit)
                self.assertEqual(judged["health_status"], health)
                if eval_exit:
                    self.assertEqual(judged["outstanding_checks"], {CHECK: state})

    def test_a_pending_marker_nobody_flipped_is_not_healthy(self):
        # What the plan job seeds: if the step never ran, the evaluator refuses.
        manifest = _manifest(self.dir, {CHECK: "pending"})
        exit_code, judged = self._evaluate(manifest)
        self.assertEqual(exit_code, 1)
        self.assertEqual(judged["health_status"], "unverified")

    def test_services_to_read_prints_bare_lines(self):
        env = {**os.environ, "SC_TLS_EXPECTED": expected(names=(SERVICE, "b")),
               "SC_TLS_EXPECTED_EXIT": "0"}
        out = subprocess.run([sys.executable, str(RECORDER), "--services-to-read"],
                             env=env, capture_output=True, timeout=60)
        self.assertEqual(out.returncode, 0)
        self.assertEqual(out.stdout, f"{SERVICE}\nb\n".encode())


def _workflow():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def _step_names(job):
    return [step.get("name") for step in job["steps"]]


class WorkflowStructureTests(unittest.TestCase):
    def setUp(self):
        self.workflow = _workflow()
        self.apply = self.workflow["jobs"]["apply"]
        self.names = _step_names(self.apply)
        self.assertIn(STEP_NAME, self.names, "210's apply job lost the live TLS check")
        self.step = self.apply["steps"][self.names.index(STEP_NAME)]

    def test_the_step_runs_after_the_apply_and_the_roll_and_before_upload(self):
        position = self.names.index(STEP_NAME)
        for earlier in ("Terraform apply (workload)",
                        "Roll ECS services to pick up updated secrets",
                        "Download deployment manifest",
                        "Update apply evidence"):
            self.assertLess(self.names.index(earlier), position, earlier)
        self.assertGreater(self.names.index("Upload staged manifest"), position)

    def test_the_step_always_runs_and_cannot_be_ignored(self):
        self.assertNotIn("if", self.step)
        self.assertNotIn("continue-on-error", self.step)

    def test_the_step_reads_terraform_and_calls_the_recorder(self):
        body = twr.strip_yaml_comments(self.step["run"])
        self.assertIn("terraform output -json service_connect_tls", body)
        self.assertIn("aws ecs describe-services", body)
        self.assertIn("scripts/ci/record_service_connect_tls_evidence.py", body)
        self.assertIn("--services-to-read", body)
        self.assertEqual(self.step.get("working-directory"),
                         "infra/terraform/environments/${{ inputs.environment }}/workload")

    def test_nothing_expected_is_hardcoded_in_the_step(self):
        body = twr.strip_yaml_comments(self.step["run"])
        for forbidden in ("arn:", "-api", "NAME_PREFIX", "acm-pca"):
            self.assertNotIn(forbidden, body, forbidden)

    def test_the_query_keeps_every_deployment_not_only_primary(self):
        # #196 review: a TLS PRIMARY beside an older deployment is `unreadable`,
        # which the recorder can only see if the query returns every entry.
        body = twr.strip_yaml_comments(self.step["run"])
        self.assertIn("deployments: deployments[].{status: status, "
                      "serviceConnectConfiguration: serviceConnectConfiguration}", body)
        self.assertNotRegex(body, r"deployments\[\?")

    def test_the_plan_job_seeds_a_pending_marker(self):
        seeded = re.search(r"validation_checks:\s*\{(?P<body>[^}]*)\}",
                           WORKFLOW.read_text(encoding="utf-8"))
        self.assertIsNotNone(seeded)
        self.assertRegex(seeded.group("body"), r'\bservice_connect_tls:\s*"pending"')


class ShellBehaviourTests(twr._ShellStepTestCase):
    """Run the step's real shell with stub terraform / aws / python3."""

    def setUp(self):
        super().setUp()
        self.step = _workflow()["jobs"]["apply"]["steps"][
            _step_names(_workflow()["jobs"]["apply"]).index(STEP_NAME)]
        self.calls = self.bin / "aws-calls"
        self.stub("terraform", 'printf "%s" "$FAKE_TF_OUTPUT"; exit "${FAKE_TF_EXIT:-0}"\n')
        self.stub("aws", (
            'if [ "$1" = "--version" ]; then echo aws-cli/fake; exit 0; fi\n'
            'echo "$*" >> "$AWS_CALLS"\n'
            'printf "%s" "$FAKE_DESCRIBE"; exit "${FAKE_AWS_EXIT:-0}"\n'))
        python = sys.executable.replace("\\", "/")
        self.stub("python3", f'exec "{python}" "$@"\n')
        self.manifest = _manifest(self.bin, {CHECK: "pending"})

    def _run(self, tf_output, describe_raw="", tf_exit="0", aws_exit="0", cluster="cna-dev-use1"):
        result = self.run_script(self.step["run"], {
            "GITHUB_WORKSPACE": str(ROOT),
            "MANIFEST_PATH": str(self.manifest),
            "CLUSTER": cluster,
            "AWS_CALLS": str(self.calls),
            "FAKE_TF_OUTPUT": tf_output, "FAKE_TF_EXIT": tf_exit,
            "FAKE_DESCRIBE": describe_raw, "FAKE_AWS_EXIT": aws_exit,
        })
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        state = json.loads(self.manifest.read_text(encoding="utf-8"))["validation_checks"][CHECK]
        calls = self.calls.read_text(encoding="utf-8") if self.calls.exists() else ""
        return state, calls

    def test_matching_tls_passes_and_reads_only_the_expected_service(self):
        state, calls = self._run(expected(), describe())
        self.assertEqual(state, "passed")
        self.assertIn(f"ecs describe-services --cluster cna-dev-use1 --services {SERVICE} --output json --query ", calls)

    def test_missing_tls_fails(self):
        self.assertEqual(self._run(expected(), describe(endpoints=[endpoint(tls=None)]))[0], "failed")

    def test_a_mixed_rollout_is_unreadable_end_to_end(self):
        # #196 review: the step's real shell, a TLS PRIMARY beside a plaintext
        # ACTIVE deployment the services-stable waiter did not wait out.
        state, calls = self._run(expected(), describe(older=[plaintext_active()]))
        self.assertEqual(state, "unreadable")
        self.assertIn("ecs describe-services", calls)

    def test_aws_error_is_unreadable(self):
        self.assertEqual(self._run(expected(), "", aws_exit="254")[0], "unreadable")

    def test_terraform_output_error_is_unreadable_and_aws_is_not_called(self):
        state, calls = self._run("", tf_exit="1")
        self.assertEqual(state, "unreadable")
        self.assertEqual(calls, "")

    def test_no_cluster_is_unreadable(self):
        state, calls = self._run(expected(), describe(), cluster="")
        self.assertEqual(state, "unreadable")
        self.assertEqual(calls, "")

    def test_disabled_is_not_applicable_and_aws_is_not_called(self):
        state, calls = self._run(expected(enabled=False))
        self.assertEqual(state, "not_applicable")
        self.assertEqual(calls, "")


def _strip_hcl(text):
    return tf_source.strip_comments(text)


class TerraformAndIamTests(unittest.TestCase):
    """Read through `tf_source`, so a tree holding an override file or a
    `.tf.json` -- either of which could redefine the `service_connect_tls`
    output this check trusts -- is refused instead of read as green."""

    @classmethod
    def setUpClass(cls):
        cls.sources = tf_source.terraform_sources(TERRAFORM)

    def _tf(self, relative):
        self.assertIn(relative, self.sources)
        return _strip_hcl(self.sources[relative])

    def test_the_module_output_carries_the_three_expected_values(self):
        text = self._tf("modules/compute/outputs.tf")
        match = re.search(r'output\s+"service_connect_tls"\s*\{(?P<body>.*?)\n\}', text, re.S)
        self.assertIsNotNone(match)
        body = match.group("body")
        self.assertRegex(body, r"enabled\s*=\s*var\.enable_service_connect_tls")
        self.assertRegex(body, r"ca_arn\s*=\s*one\(aws_acmpca_certificate_authority\.service_connect\[\*\]\.arn\)")
        self.assertRegex(body, r"service_names\s*=\s*var\.enable_service_connect_tls\s*\?\s*\[aws_ecs_service\.api\.name\]\s*:\s*\[\]")

    def test_every_workload_root_exports_it(self):
        roots = sorted((TERRAFORM / "environments").glob("*/workload"))
        self.assertTrue(roots)
        for root in roots:
            with self.subTest(root=root.parent.name):
                text = self._tf(f"environments/{root.parent.name}/workload/outputs.tf")
                self.assertRegex(text, r'output\s+"service_connect_tls"\s*\{[^}]*value\s*=\s*module\.compute\.service_connect_tls')

    def test_the_deploy_role_can_describe_services_in_both_copies(self):
        # ecs:DescribeServices carries no resource tag, so it must come from the
        # untagged ECSRead statement, not the tag-scoped ecs:*.
        sources = {
            "terraform": (self._tf("modules/identity/main.tf"), r'Sid\s*=\s*"ECSRead"'),
            "bootstrap": ((ROOT / "scripts" / "Initialize-CnaAwsGitHubSecrets.ps1").read_text(
                encoding="utf-8"), r'Sid\s*=\s*"ECSRead"'),
        }
        for label, (text, sid) in sources.items():
            with self.subTest(label):
                match = re.search(sid + r"(?P<body>.*?)(?:Sid\s*=)", text, re.S)
                self.assertIsNotNone(match)
                self.assertIn('"ecs:Describe*"', match.group("body"))
                self.assertNotIn("Condition", match.group("body"))


if __name__ == "__main__":
    unittest.main()
