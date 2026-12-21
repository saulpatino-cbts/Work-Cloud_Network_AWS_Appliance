"""Offline guard: every ECS task definition encodes a list of container OBJECTS.

`container_definitions` must be a JSON array of container objects. Until this
guard, both task definitions in the compute module were written as

    jsonencode(compact([jsonencode(merge(...)), cond ? jsonencode(...) : ""]))

`compact` only accepts strings, so each container was encoded first, and the
outer `jsonencode` then produced a JSON array of STRINGS:

    ["{\\"name\\":\\"api\\",...}"]

`terraform validate` cannot see this: the value is unknown until plan. The AWS
provider rejects it once it is known ("cannot unmarshal string into Go value
of type ... ContainerDefinition"), so the first plan of the workload root
would have failed for every environment.

WHAT THIS GUARD ASSERTS, for every `aws_ecs_task_definition` under
infra/terraform:

 1. `container_definitions` is assigned exactly one `jsonencode(...)` call,
    with no `jsonencode` nested inside it. A nested call is what turns an
    element into a string.
 2. No `compact(` appears in the expression: it works only on strings, so it
    can only be there because the elements were pre-encoded.
 3. At least one task definition was examined, so a refactor that moves or
    renames them cannot make the guard pass by finding nothing.

It reads source, not a plan. A container encoded through a local that is
itself a `jsonencode` result is not caught; keep the objects inline or in
locals that hold objects.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM = ROOT / "infra" / "terraform"
TASK_DEFINITION = re.compile(r'resource\s+"aws_ecs_task_definition"\s+"([^"]+)"\s*\{')
ASSIGNMENT = re.compile(r"\bcontainer_definitions\s*=\s*")


def _expression(body, start):
    """Return the expression text that begins at `start`, up to its end.

    The expression ends at the first newline reached at bracket depth zero.
    """
    depth = 0
    in_string = False
    index = start
    while index < len(body):
        char = body[index]
        if in_string:
            if char == "\\":
                index += 2
                continue
            if char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "\n" and depth == 0:
            break
        index += 1
    return body[start:index]


def container_definition_findings(text, where):
    """Return (names examined, findings) for the task definitions in `text`."""
    text = tf_source.strip_comments(tf_source.normalise_newlines(text))
    examined = []
    findings = []
    for match, body in tf_source.blocks(text, TASK_DEFINITION):
        name = match.group(1)
        examined.append(name)
        assignment = ASSIGNMENT.search(body)
        if assignment is None:
            findings.append(f"{where}: aws_ecs_task_definition.{name} sets no container_definitions")
            continue
        expression = _expression(body, assignment.end()).strip()
        if not expression.startswith("jsonencode("):
            findings.append(
                f"{where}: aws_ecs_task_definition.{name}: container_definitions is not "
                "a single jsonencode(...) of container objects"
            )
        if expression.count("jsonencode(") != 1:
            findings.append(
                f"{where}: aws_ecs_task_definition.{name}: container_definitions nests "
                "jsonencode, which encodes containers as JSON strings that ECS rejects"
            )
        if "compact(" in expression:
            findings.append(
                f"{where}: aws_ecs_task_definition.{name}: container_definitions uses "
                "compact(), which only works on pre-encoded strings"
            )
    return examined, findings


class ContainerDefinitionsShapeTests(unittest.TestCase):
    def test_every_task_definition_encodes_container_objects(self):
        examined = []
        findings = []
        for path in tf_source.terraform_files(TERRAFORM):
            names, problems = container_definition_findings(
                tf_source.read(path), path.relative_to(ROOT).as_posix()
            )
            examined.extend(names)
            findings.extend(problems)
        self.assertGreaterEqual(len(examined), 2, "expected the api and web task definitions")
        self.assertEqual(findings, [])

    def test_the_string_array_shape_is_refused(self):
        text = (
            'resource "aws_ecs_task_definition" "x" {\n'
            "  container_definitions = jsonencode(compact([\n"
            "    jsonencode({ name = \"a\" }),\n"
            '    "",\n'
            "  ]))\n"
            "}\n"
        )
        names, findings = container_definition_findings(text, "fixture")
        self.assertEqual(names, ["x"])
        self.assertEqual(len(findings), 2)

    def test_the_object_list_shape_passes(self):
        text = (
            'resource "aws_ecs_task_definition" "x" {\n'
            "  container_definitions = jsonencode(concat([\n"
            '    merge({ name = "a" }, {}),\n'
            "  ], local.side != null ? [local.side] : []))\n"
            '  family = "f"\n'
            "}\n"
        )
        names, findings = container_definition_findings(text, "fixture")
        self.assertEqual(names, ["x"])
        self.assertEqual(findings, [])

    def test_a_missing_assignment_is_reported(self):
        text = 'resource "aws_ecs_task_definition" "x" {\n  family = "f"\n}\n'
        _names, findings = container_definition_findings(text, "fixture")
        self.assertEqual(len(findings), 1)


if __name__ == "__main__":
    unittest.main()
