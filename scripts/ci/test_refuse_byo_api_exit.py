"""Tests for refuse_byo_api_exit.py (AWS #243, #245), on mocked state, catalog, ECS and SSM."""

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import refuse_byo_api_exit as guard  # noqa: E402
from byo_api_live import task_definition_mode  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "refuse_byo_api_exit.py"


def state(mode="byo-api"):
    document = {"version": 4, "resources": [{"mode": "managed", "type": "x", "name": "y", "instances": []}], "outputs": {}}
    if mode is not None:
        document["outputs"]["ai_mode"] = {"value": mode, "type": "string"}
    return json.dumps(document)


class ByoExitGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def catalog(self, record):
        path = Path(self.tmp.name) / "latest.json"
        path.write_text(record if isinstance(record, str) else json.dumps(record), encoding="utf-8")
        return str(path)

    def assertRefused(self, fragment, requested="saas", confirmation="", raw=None, catalog=""):
        with self.assertRaises(guard.Refusal) as raised:
            guard.check(requested, confirmation, state() if raw is None else raw, catalog)
        self.assertIn(fragment, str(raised.exception))
        return str(raised.exception)

    def test_leaving_byo_api_without_confirmation_is_refused_with_the_recovery(self):
        for confirmation in ("", "false"):
            message = self.assertRefused("nothing confirms", confirmation=confirmation)
            for step in ("Admin -> AI Engine", "CNA_BYO_EXIT_CONFIRMED", "`true`", "run 210", "delete the variable"):
                self.assertIn(step, message)
            self.assertIn(
                "run 210 with ai_mode=byo-api (with every provider it ever allowed back in CNA_BYO_AI_PROVIDERS) "
                "so the Admin -> AI Engine page shows the stored BYO credentials",
                message,
                "the owner must make the credentials visible before removing them (AWS #248)",
            )
            self.assertLess(message.index("run 210 with ai_mode=byo-api"), message.index("remove every stored BYO"))

    def test_the_catalog_alone_naming_byo_api_is_enough(self):
        message = self.assertRefused("release catalog", raw=state("saas"), catalog=self.catalog({"ai_mode": "byo-api"}))
        self.assertNotIn("workload state", message)
        self.assertRefused("release catalog", raw="", catalog=self.catalog({"ai_mode": "byo-api"}))

    def test_confirmation_true_lets_the_exit_through(self):
        info, unused = guard.check("saas", "true", state(), self.catalog({"ai_mode": "byo-api"}))
        self.assertIn("byo-api -> saas", info[0])
        self.assertFalse(unused)

    def test_other_confirmation_values_fail_the_run_in_every_mode(self):
        for value in ("True", "TRUE", "yes", "1", " true", "true ", "false\n"):
            for requested, raw in (("saas", state()), ("byo-api", state()), ("saas", state("saas")), ("saas", "")):
                with self.subTest(value=value, requested=requested):
                    self.assertRefused("must be empty, `false` or `true`", requested, value, raw)

    def test_releases_that_do_not_leave_byo_api_pass(self):
        cases = (
            ("byo-api", state(), ""),
            ("saas", state("saas"), ""),
            ("saas", "", ""),
            ("saas", json.dumps({"version": 4, "resources": []}), ""),
            ("byo-api", state("saas"), self.catalog({"ai_mode": "saas"})),
            ("saas", state("saas"), self.catalog({"run_id": "1"})),
        )
        for requested, raw, catalog in cases:
            with self.subTest(requested=requested):
                info, unused = guard.check(requested, "", raw, catalog)
                self.assertIn("does not leave byo-api", info[0])
                self.assertFalse(unused)

    def test_an_empty_state_that_still_records_byo_api_is_refused(self):
        empty = {"version": 4, "resources": [], "outputs": {"ai_mode": {"value": "byo-api", "type": "string"}}}
        message = self.assertRefused("nothing confirms", raw=json.dumps(empty))
        self.assertIn("workload state", message)
        empty["outputs"]["ai_mode"]["value"] = "saas"
        info, _ = guard.check("saas", "", json.dumps(empty), "")
        self.assertIn("does not leave byo-api", info[0])

    def test_an_empty_state_with_an_unreadable_ai_mode_output_fails_closed(self):
        """AWS #248: a present output must be saas or byo-api; only an absent one is a greenfield."""
        for output in ({"value": "unknown"}, {"value": None}, {"value": ""}, None, "byo-api"):
            with self.subTest(output=output):
                empty = {"version": 4, "resources": [], "outputs": {"ai_mode": output}}
                for requested in ("saas", "byo-api"):
                    self.assertRefused("no readable `ai_mode`", requested=requested, raw=json.dumps(empty))
        for absent in ({"version": 4, "resources": []}, {"version": 4, "resources": [], "outputs": {}}):
            info, _ = guard.check("saas", "", json.dumps(absent), "")
            self.assertIn("does not leave byo-api", info[0])

    def test_an_unused_true_is_reported(self):
        _, unused = guard.check("byo-api", "true", state(), "")
        self.assertTrue(unused)

    def test_unreadable_records_fail_closed(self):
        self.assertRefused("no readable `ai_mode`", raw=state(None))
        self.assertRefused("not JSON", raw="{")
        self.assertRefused("not readable JSON", raw="", catalog=self.catalog("{"))
        self.assertRefused("not a JSON object", raw="", catalog=self.catalog([]))
        self.assertRefused("unknown ai_mode", raw="", catalog=self.catalog({"ai_mode": "byo"}))
        self.assertRefused("neither", requested="")

    def test_catalog_read_oserror_is_refused_and_byo_evidence_is_saved(self):
        callbacks = []
        with patch.object(Path, "read_text", side_effect=OSError("permission denied")):
            with self.assertRaises(guard.Refusal) as raised:
                guard.check(
                    "saas",
                    "",
                    state("byo-api"),
                    "/catalog/latest.json",
                    (None, lambda: callbacks.append("wrote marker") or "wrote marker"),
                )
        self.assertIn("release catalog's latest record is not readable JSON", str(raised.exception))
        self.assertEqual(callbacks, ["wrote marker"])

    def test_missing_catalog_is_an_absent_record(self):
        info, unused = guard.check("saas", "", state("saas"), str(Path(self.tmp.name) / "missing.json"))
        self.assertIn("does not leave byo-api", info[0])
        self.assertFalse(unused)

    def run_script(self, env, stdin):
        return subprocess.run(
            [sys.executable, str(SCRIPT)],
            input=stdin,
            capture_output=True,
            text=True,
            env={**os.environ, "STATE_LABEL": "dev/workload", "CATALOG_FILE": "", "NAME_PREFIX": "", **env},
            check=False,
        )

    def test_the_script_exits_non_zero_with_an_error_annotation(self):
        result = self.run_script({"AI_MODE": "saas", "CNA_BYO_EXIT_CONFIRMED": ""}, state())
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::dev/workload: BYO exit guard refused:", result.stderr)

    def test_a_saas_request_without_a_name_prefix_fails_closed(self):
        result = self.run_script({"AI_MODE": "saas", "CNA_BYO_EXIT_CONFIRMED": "true"}, state("saas"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("NAME_PREFIX is not set", result.stderr)


PREFIX = "cna-dev-use1"
CLUSTER = f"{PREFIX}-cluster"
WEB, API = f"{PREFIX}-web", f"{PREFIX}-api"
MARKER = f"/{PREFIX}/byo-api-active"


def task_definition(mode, container_name, **extra):
    environment = [] if mode is None else [{"name": "CNA_AI_MODE", "value": mode}]
    return {"taskDefinition": {"containerDefinitions": [{"name": container_name, "environment": environment, **extra}, {"name": "xray"}]}}


DEFINITIONS = {
    f"td:{mode}:{role}": task_definition(value, f"cna-{role}", **extra)
    for role in ("web", "api")
    for mode, value, extra in (
        ("saas", "saas", {}),
        ("byo", "byo-api", {}),
        ("none", None, {}),
        ("valuefrom", "saas", {"secrets": [{"name": "CNA_AI_MODE", "valueFrom": "arn:aws:ssm:us-east-1:111122223333:parameter/mode"}]}),
    )
}


class FakeAws:
    """A scripted ECS and SSM: services, tasks, task definitions, the marker, and injected errors."""

    def __init__(self, services=None, tasks=None, marker=False, errors=None, definitions=None):
        # A deployed workload has both services: one given alone gets a saas sibling (see one_sided).
        self.services = {WEB: service(WEB), API: service(API), **services} if services else {}
        self.tasks = {} if tasks is None else tasks
        self.marker = marker
        self.errors = errors or {}
        self.definitions = DEFINITIONS if definitions is None else definitions
        self.calls = []

    def fail(self, key):
        error = self.errors.get(key)
        return (254, "", error) if error else None

    def __call__(self, args):
        self.calls.append(args)
        key = " ".join(args[:2])
        handler = {
            "ecs describe-services": self.describe_services,
            "ecs list-tasks": self.list_tasks,
            "ecs describe-tasks": self.describe_tasks,
            "ecs describe-task-definition": self.describe_task_definition,
            "ssm get-parameter": self.get_parameter,
            "ssm put-parameter": self.put_parameter,
            "ssm delete-parameter": self.delete_parameter,
        }.get(key)
        if handler is None:
            raise AssertionError(f"unexpected call {args}")
        return self.fail(key) or handler(args)

    def describe_services(self, args):
        names = args[args.index("--services") + 1 :]
        found = [self.services[n] for n in names if n in self.services]
        missing = [{"arn": n, "reason": "MISSING"} for n in names if n not in self.services]
        return 0, json.dumps({"services": found, "failures": missing}), ""

    def list_tasks(self, args):
        service = args[args.index("--service-name") + 1]
        desired = args[args.index("--desired-status") + 1]
        arns = [arn for arn, t in self.tasks.items() if t["service"] == service and t["desired"] == desired]
        return 0, json.dumps({"taskArns": arns}), ""

    def describe_tasks(self, args):
        arns = args[args.index("--tasks") + 1 :]
        tasks = [
            {"taskArn": a, "lastStatus": self.tasks[a]["last"],
             "taskDefinitionArn": f"{self.tasks[a]['td']}:{self.tasks[a]['service'].rsplit('-', 1)[-1]}"}
            for a in arns
        ]
        return 0, json.dumps({"tasks": tasks, "failures": []}), ""

    def describe_task_definition(self, args):
        return 0, json.dumps(self.definitions[args[-1]]), ""

    def get_parameter(self, args):
        if self.marker:
            return 0, json.dumps({"Parameter": {"Name": MARKER, "Value": "byo-api"}}), ""
        return 254, "", "An error occurred (ParameterNotFound) when calling the GetParameter operation"

    def put_parameter(self, args):
        self.marker = True
        return 0, "{}", ""

    def delete_parameter(self, args):
        if not self.marker:
            return 254, "", "An error occurred (ParameterNotFound) when calling the DeleteParameter operation"
        self.marker = False
        return 0, "", ""


def one_sided(aws, absent):
    """Drop the sibling FakeAws added, for a read that finds only one service."""
    del aws.services[absent]
    return aws


def service(name, *deployments, status="ACTIVE"):
    return {
        "serviceName": name,
        "status": status,
        "deployments": [
            {"status": s, "taskDefinition": f"{td}:{name.rsplit('-', 1)[-1]}", "runningCount": running, "pendingCount": 0}
            for s, td, running in deployments
        ],
    }


class LastingSourceTests(unittest.TestCase):
    """AWS #245: live ECS first, the SSM marker second, both read only for a saas request."""

    def run_main(self, aws, argv=("check",), raw=None, **env):
        environment = {"STATE_LABEL": "dev/workload", "CATALOG_FILE": "", "NAME_PREFIX": PREFIX, **env}
        out, err = io.StringIO(), io.StringIO()
        stdout, stderr = sys.stdout, sys.stderr
        sys.stdout, sys.stderr = out, err
        try:
            code = guard.main(list(argv), environment, io.StringIO(state("saas") if raw is None else raw), aws)
        finally:
            sys.stdout, sys.stderr = stdout, stderr
        return code, out.getvalue(), err.getvalue()

    def saas_everywhere(self):
        return FakeAws(
            services={WEB: service(WEB, ("PRIMARY", "td:saas", 1)), API: service(API, ("PRIMARY", "td:saas", 1))},
            tasks={"t1": {"service": WEB, "desired": "RUNNING", "last": "RUNNING", "td": "td:saas"}},
        )

    def test_live_byo_api_refuses_saas_even_when_state_and_catalog_say_saas(self):
        aws = FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:saas", 1), ("ACTIVE", "td:byo", 1))})
        code, _, err = self.run_main(aws, AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="")
        self.assertEqual(code, 1)
        self.assertIn(f"live ECS ({WEB} deployment ACTIVE)", err)
        code, out, _ = self.run_main(aws, AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
        self.assertEqual(code, 0, out)
        self.assertIn("byo-api -> saas", out)

    def test_draining_and_stopping_tasks_count(self):
        for desired, last in (("STOPPED", "DEACTIVATING"), ("STOPPED", "STOPPING"), ("RUNNING", "PENDING")):
            aws = FakeAws(
                services={API: service(API, ("PRIMARY", "td:saas", 1))},
                tasks={"old": {"service": API, "desired": desired, "last": last, "td": "td:byo"}},
            )
            with self.subTest(last=last):
                code, _, err = self.run_main(aws, AI_MODE="saas")
                self.assertEqual(code, 1)
                self.assertIn(f"{API} task {last}", err)
        stopped = FakeAws(tasks={"gone": {"service": API, "desired": "STOPPED", "last": "STOPPED", "td": "td:byo"}},
                          services={API: service(API)})
        self.assertEqual(self.run_main(stopped, AI_MODE="saas")[0], 0)

    def test_a_task_definition_without_a_mode_counts_as_byo_api(self):
        aws = FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:none", 1))})
        code, _, err = self.run_main(aws, AI_MODE="saas")
        self.assertEqual(code, 1)
        self.assertIn("live ECS", err)

    def test_only_the_service_application_container_can_establish_saas(self):
        for role, name in (("web", WEB), ("api", API)):
            saas = [{"name": "CNA_AI_MODE", "value": "saas"}]
            for label, app, sidecar, expected in (
                ("missing mode", {"name": f"cna-{role}"}, {"name": "sidecar", "environment": saas}, 1),
                ("file backed", {"name": f"cna-{role}", "environment": saas,
                                 "environmentFiles": [{"value": "arn:file", "type": "s3"}]}, {"name": "sidecar"}, 1),
                ("missing app", {"name": "other-app"}, {"name": "sidecar", "environment": saas}, 1),
                ("sidecar byo", {"name": f"cna-{role}", "environment": saas},
                 {"name": "sidecar", "environment": [{"name": "CNA_AI_MODE", "value": "byo-api"}]}, 0),
            ):
                with self.subTest(role=role, case=label):
                    definition = {"taskDefinition": {"containerDefinitions": [app, sidecar]}}
                    aws = FakeAws(services={name: service(name, ("PRIMARY", "td:case", 1))},
                                  definitions={f"td:case:{role}": definition})
                    code, _, err = self.run_main(aws, AI_MODE="saas")
                    self.assertEqual(code, expected, err)
                    if expected:
                        self.assertTrue(aws.marker)
                        self.assertIn("live ECS", err)
                        code, _, _ = self.run_main(aws, ("clear",), AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
                        self.assertEqual(code, 1)
                        self.assertTrue(aws.marker)

    def test_ambiguous_modes_and_wrong_container_never_establish_saas(self):
        aws = FakeAws()
        cache = {}
        self.assertEqual(task_definition_mode(aws, "td:saas:web", "cna-web", cache), "saas")
        self.assertIsNone(task_definition_mode(aws, "td:saas:web", "cna-api", cache))
        self.assertIsNone(task_definition_mode(aws, "td:saas:web", None, cache))
        for containers in (
            [{"name": "cna-web", "environment": [{"name": "CNA_AI_MODE", "value": "saas"}] * 2}],
            [{"name": "cna-web", "environment": [{"name": "CNA_AI_MODE", "value": "saas"}]}] * 2,
        ):
            with self.subTest(containers=containers):
                aws = FakeAws(definitions={"td:ambiguous": {"taskDefinition": {"containerDefinitions": containers}}})
                self.assertIsNone(task_definition_mode(aws, "td:ambiguous", "cna-web", {}))

    def test_a_sidecar_secret_mode_still_refuses(self):
        definition = task_definition("saas", "cna-web")
        definition["taskDefinition"]["containerDefinitions"][1]["secrets"] = [
            {"name": "CNA_AI_MODE", "valueFrom": "arn:secret"}
        ]
        aws = FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:case", 1))},
                      definitions={"td:case:web": definition})
        code, _, err = self.run_main(aws, AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
        self.assertEqual(code, 1)
        self.assertIn("supplies CNA_AI_MODE through `secrets`", err)
        self.assertFalse(aws.marker)

    def test_a_sidecar_secret_refusal_saves_ambiguous_application_mode(self):
        definition = task_definition("saas", "cna-web")
        definition["taskDefinition"]["containerDefinitions"][0]["environment"].append(
            {"name": "CNA_AI_MODE", "value": "saas"}
        )
        definition["taskDefinition"]["containerDefinitions"][1]["secrets"] = [
            {"name": "CNA_AI_MODE", "valueFrom": "arn:secret"}
        ]
        aws = FakeAws(
            services={WEB: service(WEB, ("PRIMARY", "td:case", 1))},
            definitions={"td:case:web": definition},
        )
        code, _, err = self.run_main(aws, AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
        self.assertEqual(code, 1)
        self.assertIn("supplies CNA_AI_MODE through `secrets`", err)
        self.assertTrue(aws.marker)

    def test_the_marker_refuses_when_ecs_has_no_tasks(self):
        aws = FakeAws(services={WEB: service(WEB), API: service(API)}, marker=True)
        code, _, err = self.run_main(aws, AI_MODE="saas")
        self.assertEqual(code, 1)
        self.assertIn(f"SSM marker {MARKER}", err)
        self.assertNotIn("live ECS", err)
        self.assertIn("CNA_BYO_EXIT_CONFIRMED", err)

    def test_a_saas_environment_with_no_lasting_record_passes(self):
        code, out, _ = self.run_main(self.saas_everywhere(), AI_MODE="saas")
        self.assertEqual(code, 0)
        self.assertIn("does not leave byo-api", out)
        missing = FakeAws(errors={"ecs describe-services": "An error occurred (ClusterNotFoundException)"})
        self.assertEqual(self.run_main(missing, AI_MODE="saas")[0], 0)

    def test_read_errors_fail_closed_even_when_confirmed(self):
        for key, error in (
            ("ecs describe-services", "An error occurred (AccessDeniedException)"),
            ("ecs list-tasks", "An error occurred (ThrottlingException)"),
            ("ecs describe-tasks", "Could not connect to the endpoint URL"),
            ("ecs describe-task-definition", "An error occurred (ClientException)"),
            ("ssm get-parameter", "An error occurred (AccessDeniedException)"),
        ):
            aws = self.saas_everywhere()
            aws.errors = {key: error}
            with self.subTest(key=key):
                code, _, err = self.run_main(aws, AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
                self.assertEqual(code, 1)
                self.assertIn("cannot be ruled out", err)
                self.assertEqual("Re-run the bootstrap" in err, "AccessDenied" in error)

    def test_failures_other_than_missing_fail_closed(self):
        aws = FakeAws()
        original = aws.__call__

        def with_failure(args):
            code, out, err = original(args)
            if args[:2] == ["ecs", "describe-services"]:
                document = json.loads(out)
                document["failures"] = [{"arn": WEB, "reason": "INTERNAL"}]
                out = json.dumps(document)
            return code, out, err

        code, _, err = self.run_main(with_failure, AI_MODE="saas")
        self.assertEqual(code, 1)
        self.assertIn("INTERNAL", err)

    def test_a_byo_api_request_writes_the_marker_without_reading_ecs(self):
        aws = FakeAws(errors={"ecs describe-services": "must not be read"})
        code, out, _ = self.run_main(aws, raw=state("byo-api"), AI_MODE="byo-api")
        self.assertEqual(code, 0, out)
        self.assertTrue(aws.marker)
        self.assertIn(f"wrote the BYO marker {MARKER}", out)
        self.assertEqual([c[:2] for c in aws.calls], [["ssm", "put-parameter"]])
        self.assertIn("--overwrite", aws.calls[0])
        failing = FakeAws(errors={"ssm put-parameter": "An error occurred (AccessDeniedException)"})
        code, _, err = self.run_main(failing, raw=state("byo-api"), AI_MODE="byo-api")
        self.assertEqual(code, 1)
        self.assertIn("Re-run the bootstrap", err)

    def test_an_unused_true_still_warns(self):
        code, out, _ = self.run_main(FakeAws(), raw=state("byo-api"), AI_MODE="byo-api", CNA_BYO_EXIT_CONFIRMED="true")
        self.assertEqual(code, 0)
        self.assertIn("::warning::CNA_BYO_EXIT_CONFIRMED", out)

    def test_clear_removes_the_marker_only_when_every_live_task_is_saas(self):
        aws = self.saas_everywhere()
        aws.marker = True
        code, out, _ = self.run_main(aws, ("clear",), AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
        self.assertEqual(code, 0, out)
        self.assertFalse(aws.marker)
        self.assertIn(f"removed {MARKER}", out)

    def test_drain_waits_for_old_tasks_then_fails_keeping_the_marker(self):
        aws = FakeAws(
            services={WEB: service(WEB, ("PRIMARY", "td:saas", 1)), API: service(API, ("PRIMARY", "td:saas", 1))},
            tasks={"old": {"service": WEB, "desired": "STOPPED", "last": "DEACTIVATING", "td": "td:byo"}},
        )
        ticks = iter(range(0, 10_000, 15))
        sleeps = []

        def sleep(seconds):
            sleeps.append(seconds)
            if len(sleeps) == 2:
                aws.tasks["old"]["last"] = "STOPPED"

        env = {"AI_MODE": "saas", "NAME_PREFIX": PREFIX, "CLEAR_WAIT_SECONDS": "60"}
        code, lines = guard.drain(aws, env, sleep, lambda: next(ticks))
        self.assertEqual((code, len(sleeps)), (0, 2))
        self.assertTrue(aws.marker, "a live byo-api task with no marker writes the marker (#245 review)")
        self.assertIn("wrote the missing BYO marker", lines[0])
        self.assertNotIn(["ssm", "delete-parameter"], [c[:2] for c in aws.calls], "drain never deletes")
        aws.tasks["old"]["last"] = "RUNNING"
        code, lines = guard.drain(aws, {**env, "CLEAR_WAIT_SECONDS": "30"}, lambda _: None, lambda: next(ticks))
        self.assertEqual(code, 1)
        self.assertTrue(aws.marker)
        self.assertIn("is not recorded in the catalog", lines[-1])
        self.assertEqual(guard.drain(FakeAws(errors={"ecs describe-services": "x"}), {"AI_MODE": "byo-api"})[0], 0)

    def test_drain_seeds_only_on_the_first_poll(self):
        aws = FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:byo", 1))})
        ticks = iter((0, 0, 15, 30))
        code, _ = guard.drain(
            aws, {"AI_MODE": "saas", "NAME_PREFIX": PREFIX, "CLEAR_WAIT_SECONDS": "30"},
            lambda _: None, lambda: next(ticks),
        )
        self.assertEqual(code, 1)
        self.assertEqual([call[:2] for call in aws.calls].count(["ssm", "get-parameter"]), 1)
        self.assertEqual([call[:2] for call in aws.calls].count(["ssm", "put-parameter"]), 1)

    def test_marker_read_failure_does_not_repeat_with_multiple_live_definitions(self):
        aws = FakeAws(
            services={WEB: service(WEB, ("PRIMARY", "td:byo", 1), ("ACTIVE", "td:byo", 1)),
                      API: service(API, ("PRIMARY", "td:byo", 1))},
            errors={"ssm get-parameter": "ThrottlingException"},
        )
        code, _, err = self.run_main(aws, ("clear",), AI_MODE="saas")
        self.assertEqual(code, 1)
        self.assertIn("ssm get-parameter", err)
        self.assertTrue(aws.marker)
        self.assertEqual([call[:2] for call in aws.calls].count(["ssm", "get-parameter"]), 1)
        self.assertEqual([call[:2] for call in aws.calls].count(["ssm", "put-parameter"]), 1)
        self.assertIn(["ecs", "describe-task-definition", "--task-definition", "td:byo:api"], aws.calls)

    def test_literal_application_byo_is_saved_before_sidecar_secret_refusal(self):
        definition = task_definition("byo-api", "cna-web")
        definition["taskDefinition"]["containerDefinitions"][1]["secrets"] = [{"name": "CNA_AI_MODE", "valueFrom": "arn:secret"}]
        aws = FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:case", 1))},
                      definitions={"td:case:web": definition})
        code, _, err = self.run_main(aws, AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
        self.assertEqual(code, 1)
        self.assertTrue(aws.marker)
        self.assertIn("supplies CNA_AI_MODE through `secrets`", err)

    def test_failed_task_definition_is_read_once_per_scan(self):
        aws = FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:saas", 1), ("ACTIVE", "td:saas", 1)),
                                API: service(API, ("PRIMARY", "td:byo", 1))})

        def failing(args):
            if args[:2] == ["ecs", "describe-task-definition"] and args[-1] == "td:saas:web":
                aws.calls.append(args)
                return 254, "", "ThrottlingException"
            return aws(args)

        code, _, err = self.run_main(failing, AI_MODE="saas")
        self.assertEqual(code, 1)
        self.assertEqual(err.count("reading td:saas:web failed"), 1)
        self.assertEqual(aws.calls.count(["ecs", "describe-task-definition", "--task-definition", "td:saas:web"]), 1)
        self.assertTrue(aws.marker)

    def test_clear_rereads_live_ecs_even_without_a_marker(self):
        """#245 review: a byo-api task with no marker (an older release) must not pass silently."""
        aws = FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:saas", 1)), API: service(API, ("PRIMARY", "td:byo", 1))})
        code, out, err = self.run_main(aws, ("clear",), AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
        self.assertEqual(code, 1)
        self.assertTrue(aws.marker)
        self.assertIn("wrote the missing BYO marker", out)
        self.assertIn("run a byo-api task definition again", out)

    def test_clear_keeps_the_marker_without_a_confirmation_or_outside_saas(self):
        for env in ({"AI_MODE": "saas", "CNA_BYO_EXIT_CONFIRMED": ""}, {"AI_MODE": "byo-api", "CNA_BYO_EXIT_CONFIRMED": "true"}):
            aws = self.saas_everywhere()
            aws.marker = True
            with self.subTest(env=env):
                self.assertEqual(self.run_main(aws, ("clear",), **env)[0], 0)
                self.assertTrue(aws.marker)
        aws = self.saas_everywhere()
        code, out, _ = self.run_main(aws, ("clear",), AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
        self.assertEqual(code, 0)
        self.assertIn("nothing to clear", out)

    def test_drain_and_clear_refuse_when_the_prefix_names_no_deployed_service(self):
        """#245 review: after the apply, a missing cluster or service means NAME_PREFIX is wrong, not drained."""
        env = {"AI_MODE": "saas", "CNA_BYO_EXIT_CONFIRMED": "true"}
        cases = {
            "no service": FakeAws(marker=True),
            "web only": one_sided(FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:saas", 1))}, marker=True), API),
            "no cluster": FakeAws(errors={"ecs describe-services": "An error occurred (ClusterNotFoundException)"}, marker=True),
            "api INACTIVE": FakeAws(
                services={WEB: service(WEB, ("PRIMARY", "td:saas", 1)), API: service(API, status="INACTIVE")}, marker=True
            ),
        }
        for case, aws in cases.items():
            for command in ("drain", "clear"):
                with self.subTest(case=case, command=command):
                    code, _, err = self.run_main(aws, (command,), **env)
                    self.assertEqual(code, 1)
                    self.assertIn("NAME_PREFIX does not name the deployed workload", err)
                    self.assertTrue(aws.marker)

    def test_a_split_service_read_refuses_and_greenfield_needs_both_absent(self):
        """Azure #204 mirror: one service found and the other not-found is not a greenfield."""
        splits = [
            (present, absent, aws)
            for present, absent in ((WEB, API), (API, WEB))
            for aws in (
                one_sided(FakeAws(services={present: service(present, ("PRIMARY", "td:saas", 1))}), absent),
                FakeAws(services={present: service(present, ("PRIMARY", "td:saas", 1)), absent: service(absent, status="INACTIVE")}),
            )
        ]
        for present, absent, aws in splits:
            with self.subTest(present=present, absent=absent):
                code, _, err = self.run_main(aws, AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
                self.assertEqual(code, 1)
                self.assertIn(f"found {present} but not {absent}", err)
        greenfields = {
            "both missing": FakeAws(),
            "both INACTIVE": FakeAws(services={WEB: service(WEB, status="INACTIVE"), API: service(API, status="INACTIVE")}),
        }
        for label, aws in greenfields.items():
            with self.subTest(greenfield=label):
                code, out, _ = self.run_main(aws, AI_MODE="saas")
                self.assertEqual(code, 0, out)

    def test_a_mode_supplied_through_secrets_refuses(self):
        """Azure #204 mirror: a valueFrom CNA_AI_MODE cannot be read, even beside a literal saas."""
        aws = FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:valuefrom", 1)), API: service(API, ("PRIMARY", "td:saas", 1))})
        code, _, err = self.run_main(aws, AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
        self.assertEqual(code, 1)
        self.assertIn("supplies CNA_AI_MODE through `secrets`", err)
        self.assertNotIn("111122223333", err)

    def test_live_byo_api_writes_the_marker_before_a_failing_ssm_read(self):
        """#245 review: a throttled marker read must not lose the live byo-api evidence."""
        aws = FakeAws(
            services={API: service(API, ("PRIMARY", "td:byo", 1))},
            errors={"ssm get-parameter": "An error occurred (ThrottlingException)"},
        )
        code, _, err = self.run_main(aws, AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
        self.assertEqual(code, 1, "the read error still fails the run, confirmed or not")
        self.assertIn("ssm get-parameter", err)
        self.assertTrue(aws.marker)
        calls = [c[:2] for c in aws.calls]
        self.assertLess(calls.index(["ssm", "put-parameter"]), calls.index(["ssm", "get-parameter"]))

    def test_live_evidence_survives_later_ecs_errors(self):
        for failure in ("listing", "definition", "earlier definition"):
            for command in ("check", "drain", "clear"):
                with self.subTest(failure=failure, command=command):
                    deployments = [("PRIMARY", "td:byo", 1)]
                    if failure == "definition":
                        deployments.append(("ACTIVE", "td:saas", 1))
                    elif failure == "earlier definition":
                        deployments.insert(0, ("ACTIVE", "td:saas", 1))
                    aws = FakeAws(services={WEB: service(WEB, *deployments), API: service(API)})

                    def failing(args):
                        if failure == "listing" and args[:2] == ["ecs", "list-tasks"] and API in args:
                            return 254, "", "ThrottlingException"
                        if failure != "listing" and args[:2] == ["ecs", "describe-task-definition"] and args[-1] == "td:saas:web":
                            return 254, "", "ThrottlingException"
                        return aws(args)

                    code, _, err = self.run_main(failing, (command,), AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
                    self.assertEqual(code, 1)
                    self.assertIn("failed", err)
                    self.assertTrue(aws.marker)

    def test_split_service_evidence_is_saved_before_refusal(self):
        for command in ("check", "drain", "clear"):
            aws = one_sided(FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:byo", 1))}), API)
            with self.subTest(command=command):
                code, _, err = self.run_main(aws, (command,), AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
                self.assertEqual(code, 1)
                self.assertTrue(aws.marker)
                self.assertIn("cannot be ruled out", err)

    def test_partial_describe_tasks_saves_returned_byo_before_failure(self):
        aws = FakeAws(
            services={WEB: service(WEB)},
            tasks={"old": {"service": WEB, "desired": "RUNNING", "last": "RUNNING", "td": "td:byo"}},
        )

        def partial(args):
            code, out, err = aws(args)
            if args[:2] == ["ecs", "describe-tasks"]:
                document = json.loads(out)
                document["failures"] = [{"reason": "INTERNAL"}]
                out = json.dumps(document)
            return code, out, err

        code, _, err = self.run_main(partial, AI_MODE="saas")
        self.assertEqual(code, 1)
        self.assertIn("INTERNAL", err)
        self.assertTrue(aws.marker)

    def test_drain_and_clear_write_marker_even_if_marker_read_fails(self):
        for command in ("drain", "clear"):
            aws = FakeAws(
                services={WEB: service(WEB, ("PRIMARY", "td:byo", 1))},
                errors={"ssm get-parameter": "ThrottlingException"},
            )
            with self.subTest(command=command):
                code, _, err = self.run_main(aws, (command,), AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
                self.assertEqual(code, 1)
                self.assertIn("ssm get-parameter", err)
                self.assertTrue(aws.marker)
                calls = [c[:2] for c in aws.calls]
                self.assertLess(calls.index(["ssm", "get-parameter"]), calls.index(["ssm", "put-parameter"]))

    def test_marker_read_and_write_errors_are_both_reported(self):
        aws = FakeAws(
            services={WEB: service(WEB, ("PRIMARY", "td:byo", 1))},
            errors={"ssm get-parameter": "ThrottlingException", "ssm put-parameter": "AccessDeniedException"},
        )
        code, _, err = self.run_main(aws, ("clear",), AI_MODE="saas")
        self.assertEqual(code, 1)
        self.assertIn("ssm get-parameter", err)
        self.assertIn("ssm put-parameter", err)
        self.assertFalse(aws.marker)

    def test_recorded_byo_is_saved_before_lasting_source_errors(self):
        for source in ("state", "catalog"):
            for error in ("ecs describe-services", "ssm get-parameter"):
                with self.subTest(source=source, error=error), tempfile.TemporaryDirectory() as folder:
                    catalog = Path(folder, "latest.json")
                    catalog.write_text(json.dumps({"ai_mode": "byo-api" if source == "catalog" else "saas"}), encoding="utf-8")
                    aws = FakeAws(errors={error: "ThrottlingException"})
                    code, _, err = self.run_main(
                        aws, raw=state("byo-api" if source == "state" else "saas"),
                        AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true", CATALOG_FILE=str(catalog),
                    )
                    self.assertEqual(code, 1)
                    self.assertIn(error, err)
                    self.assertTrue(aws.marker)
                    calls = [c[:2] for c in aws.calls]
                    self.assertLess(calls.index(["ssm", "put-parameter"]), calls.index(error.split()))

    def test_bad_record_does_not_hide_other_byo_evidence(self):
        for bad in ("catalog", "state"):
            for evidence in ("record", "ecs"):
                with self.subTest(bad=bad, evidence=evidence), tempfile.TemporaryDirectory() as folder:
                    catalog = Path(folder, "latest.json")
                    catalog.write_text(
                        "{" if bad == "catalog" else json.dumps({"ai_mode": "byo-api" if evidence == "record" else "saas"}),
                        encoding="utf-8",
                    )
                    raw = "{" if bad == "state" else state("byo-api" if evidence == "record" else "saas")
                    aws = FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:byo", 1))} if evidence == "ecs" else None)
                    code, _, err = self.run_main(aws, raw=raw, AI_MODE="saas", CATALOG_FILE=str(catalog))
                    self.assertEqual(code, 1)
                    self.assertIn("JSON", err)
                    self.assertTrue(aws.marker)
                    self.assertIn(["ecs", "describe-services"], [c[:2] for c in aws.calls])

    def test_seed_is_conservative_when_a_source_is_unreadable(self):
        cases = (
            FakeAws(errors={"ecs describe-services": "ThrottlingException"}),
            one_sided(FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:byo", 1))}), API),
        )
        for aws in cases:
            with self.subTest(aws=aws):
                code, out, _ = self.run_main(aws, ("seed",))
                self.assertEqual(code, 0)
                self.assertTrue(aws.marker)
                self.assertIn("::warning::", out)

    def test_seed_reads_each_source_on_its_own(self):
        """#245 review: an unreadable state or ECS must not hide a catalog that says byo-api."""
        with tempfile.TemporaryDirectory() as folder:
            catalog = Path(folder, "latest.json")
            catalog.write_text(json.dumps({"ai_mode": "byo-api"}), encoding="utf-8")
            aws = FakeAws(errors={"ecs describe-services": "An error occurred (AccessDeniedException)"})
            code, out, _ = self.run_main(aws, ("seed",), raw="not json", CATALOG_FILE=str(catalog))
        self.assertEqual(code, 0)
        self.assertTrue(aws.marker)
        self.assertIn("release catalog say byo-api", out)
        self.assertIn("::warning::dev/workload: could not read workload state", out)
        self.assertIn("could not read live ECS", out)

    def test_seed_treats_catalog_read_oserror_as_unreadable_and_writes_marker(self):
        aws = FakeAws()
        with patch.object(Path, "read_text", side_effect=OSError("permission denied")):
            code, out, _ = self.run_main(
                aws,
                ("seed",),
                raw=state("saas"),
                CATALOG_FILE="/catalog/latest.json",
            )
        self.assertEqual(code, 0)
        self.assertTrue(aws.marker)
        self.assertIn("::warning::", out)
        self.assertIn("not readable JSON", out)

    def test_clear_fails_closed_on_read_errors(self):
        aws = self.saas_everywhere()
        aws.marker = True
        aws.errors = {"ecs list-tasks": "An error occurred (ThrottlingException)"}
        code, _, err = self.run_main(aws, ("clear",), AI_MODE="saas", CNA_BYO_EXIT_CONFIRMED="true")
        self.assertEqual(code, 1)
        self.assertTrue(aws.marker)
        self.assertIn("BYO marker clear failed", err)

    def test_a_primary_deployment_with_no_tasks_counts(self):
        """#245 review: ECS starts the PRIMARY's task definition again on a replacement or scale-up."""
        aws = FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:byo", 0))})
        code, _, err = self.run_main(aws, AI_MODE="saas")
        self.assertEqual(code, 1)
        self.assertIn(f"{WEB} deployment PRIMARY", err)

    def test_an_inactive_service_with_a_stopping_task_counts(self):
        """#245 review: a deleted (INACTIVE) service's tasks can still be stopping."""
        aws = FakeAws(
            services={API: service(API, status="INACTIVE")},
            tasks={"old": {"service": API, "desired": "STOPPED", "last": "STOPPING", "td": "td:byo"}},
        )
        one_sided(aws, WEB)
        code, _, err = self.run_main(aws, AI_MODE="saas")
        self.assertEqual(code, 1)
        self.assertIn(f"{API} task STOPPING", err)

    def test_a_saas_check_that_sees_byo_api_writes_the_marker_before_deciding(self):
        """#245 review: refused or confirmed, a saas check that sees byo-api persists the marker."""
        for confirmation, expected in (("", 1), ("true", 0)):
            for raw, catalog_mode in ((state("byo-api"), None), (state("saas"), "byo-api")):
                aws = FakeAws()
                env = {"AI_MODE": "saas", "CNA_BYO_EXIT_CONFIRMED": confirmation}
                with tempfile.TemporaryDirectory() as tmp:
                    if catalog_mode:
                        path = Path(tmp) / "latest.json"
                        path.write_text(json.dumps({"ai_mode": catalog_mode}), encoding="utf-8")
                        env["CATALOG_FILE"] = str(path)
                    with self.subTest(confirmation=confirmation, catalog=catalog_mode):
                        code, out, _ = self.run_main(aws, raw=raw, **env)
                        self.assertEqual(code, expected)
                        self.assertTrue(aws.marker)
                        self.assertIn(["ssm", "put-parameter"], [c[:2] for c in aws.calls])
                        if expected == 0:
                            self.assertIn(f"wrote the BYO marker {MARKER}", out)
        aws = self.saas_everywhere()
        self.assertEqual(self.run_main(aws, AI_MODE="saas")[0], 0)
        self.assertFalse(aws.marker, "a saas check that sees no byo-api writes nothing")

    def test_seed_writes_the_marker_before_a_destroy_and_never_fails(self):
        aws = FakeAws()
        code, out, _ = self.run_main(aws, ("seed",), raw=state("byo-api"))
        self.assertEqual(code, 0)
        self.assertTrue(aws.marker)
        self.assertIn("wrote the BYO marker", out)
        aws = self.saas_everywhere()
        self.assertEqual(self.run_main(aws, ("seed",))[0], 0)
        self.assertFalse(aws.marker)
        failing = FakeAws(errors={"ssm put-parameter": "An error occurred (AccessDeniedException)"})
        code, out, _ = self.run_main(failing, ("seed",), raw=state("byo-api"))
        self.assertEqual(code, 0)
        self.assertIn("::warning::", out)

    def test_seed_carryforward_only_writes_for_evidence(self):
        next_prefix = "cna-dev-next"
        next_marker = f"/{next_prefix}/byo-api-active"
        cases = (
            ("clean saas", FakeAws(), state("saas"), False),
            ("marker only", FakeAws(marker=True), state("saas"), True),
            ("byo state", FakeAws(), state("byo-api"), True),
            ("byo live", FakeAws(services={WEB: service(WEB, ("PRIMARY", "td:byo", 1))}), state("saas"), True),
            ("unreadable state", FakeAws(), "{", True),
            ("unreadable ECS", FakeAws(errors={"ecs describe-services": "AccessDeniedException"}), state("saas"), True),
            ("unreadable marker", FakeAws(errors={"ssm get-parameter": "AccessDeniedException"}), state("saas"), True),
        )
        for case, aws, raw, expected in cases:
            with self.subTest(case=case):
                code, out, _ = self.run_main(aws, ("seed",), raw=raw, NEXT_NAME_PREFIX=next_prefix)
                writes = [call[call.index("--name") + 1] for call in aws.calls if call[:2] == ["ssm", "put-parameter"]]
                self.assertEqual(code, 0)
                self.assertIn(["ssm", "get-parameter", "--name", MARKER], aws.calls)
                self.assertEqual(next_marker in writes, expected)
                if case == "marker only":
                    self.assertIn("deployed BYO marker already exists", out)
                if case in ("unreadable ECS", "unreadable marker"):
                    self.assertIn("Re-run the bootstrap", out)

        aws = FakeAws()
        with patch.object(Path, "read_text", return_value=json.dumps({"ai_mode": "byo-api"})):
            code, _, _ = self.run_main(
                aws, ("seed",), CATALOG_FILE="latest.json", NEXT_NAME_PREFIX=next_prefix
            )
        self.assertEqual(code, 0)
        self.assertIn(
            next_marker,
            [call[call.index("--name") + 1] for call in aws.calls if call[:2] == ["ssm", "put-parameter"]],
        )

    def test_seed_carryforward_write_failure_fails_but_still_seeds_original(self):
        next_prefix = "cna-dev-next"
        next_marker = f"/{next_prefix}/byo-api-active"

        class FailNextWrite(FakeAws):
            def put_parameter(self, args):
                if args[args.index("--name") + 1] == next_marker:
                    return 254, "", "AccessDeniedException sensitive AWS error"
                return super().put_parameter(args)

        aws = FailNextWrite()
        code, out, err = self.run_main(aws, ("seed",), raw=state("byo-api"), NEXT_NAME_PREFIX=next_prefix)
        self.assertEqual(code, 1)
        self.assertTrue(aws.marker)
        self.assertIn("could not preserve", err)
        self.assertIn("Re-run the bootstrap", err)
        self.assertNotIn("sensitive AWS error", out + err)
        self.assertEqual(
            [call[call.index("--name") + 1] for call in aws.calls if call[:2] == ["ssm", "put-parameter"]],
            [next_marker, MARKER],
        )

    def test_seed_without_distinct_next_prefix_retains_best_effort_behavior(self):
        for next_prefix in ("", PREFIX):
            with self.subTest(next_prefix=next_prefix):
                aws = FakeAws(errors={"ssm put-parameter": "AccessDeniedException"})
                code, out, _ = self.run_main(
                    aws, ("seed",), raw=state("byo-api"), NEXT_NAME_PREFIX=next_prefix
                )
                self.assertEqual(code, 0)
                self.assertIn("::warning::", out)
                self.assertFalse(any(call[:2] == ["ssm", "get-parameter"] for call in aws.calls))

    def test_report_never_fails(self):
        for aws in (FakeAws(marker=True), FakeAws(), FakeAws(errors={"ssm get-parameter": "AccessDeniedException"})):
            code, out, _ = self.run_main(aws, ("report",))
            self.assertEqual(code, 0)
        self.assertIn("is kept", self.run_main(FakeAws(marker=True), ("report",))[1])
        self.assertEqual(self.run_main(FakeAws(), ("nope",))[0], 2)

    def test_names_follow_the_compute_module(self):
        self.assertEqual(
            guard.names(PREFIX), {"cluster": CLUSTER, "services": (WEB, API), "marker": MARKER}
        )
        with self.assertRaises(guard.Refusal):
            guard.names("")


if __name__ == "__main__":
    unittest.main()
