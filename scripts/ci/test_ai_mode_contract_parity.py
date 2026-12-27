"""Offline guard: web and api carry one AI mode contract (AWS #217).

Mirror of the Azure appliance's guard of the same name (Azure #173, core
#305). The BYO data-egress acknowledgement is bound to `CNA_AI_MODE` and
`CNA_BYO_AI_PROVIDERS`. If web and api disagree, each tier withdraws the
other's acknowledgement on every startup and BYO stays blocked. This guard
pins, in each workload root:

* `module "compute"`'s `api_environment` and `web_environment` are literal
  `merge(...)` calls whose every argument is a bare `local.*` or a literal
  map (a conditional, a variable or a call is refused, so nothing can drop or
  override the contract on one tier), that merge `local.ai_mode_env_vars` and
  `local.byo_ai_env_vars` exactly once each, and every other `local.*` they
  merge is one this guard has read and found free of the contract keys and
  of the contract locals;
* no `.tf` file under `infra/terraform/` writes a contract key (bare or
  quoted, with `=` or `:`) except the one definition each in the workload
  `locals.tf`;
* `effective_byo_ai_providers` is de-duplicated but never sorted: the order is
  Core's tie-break (Azure #153, AWS #52), and only the epoch trigger sorts;
* `enable_byo_api` (CNA_ENABLE_BYO_API, the R-021 gate) refuses byo-api.

Standard library only; no Terraform, no cloud.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
WORKLOAD_ROOTS = ("environments/dev/workload", "environments/prod/workload")

CONTRACT_KEYS = ("CNA_AI_MODE", "CNA_BYO_AI_PROVIDERS")
CONTRACT_LOCALS = ("ai_mode_env_vars", "byo_ai_env_vars")
ENVIRONMENTS = ("api_environment", "web_environment")

MODULE_HEADER = re.compile(r'(?m)^module[ \t]+"(?P<first>[^"]+)"[ \t]*\{')
LOCALS_HEADER = re.compile(r"(?m)^locals[ \t]*\{")
VARIABLE_HEADER = re.compile(r'(?m)^variable[ \t]+"(?P<first>[^"]+)"[ \t]*\{')

SOURCES = {}


def setUpModule():
    for relative, text in tf_source.terraform_sources(TERRAFORM_DIR).items():
        SOURCES[relative] = tf_source.strip_comments(text)


DEPTH_STEP = {"(": 1, "{": 1, "[": 1, ")": -1, "}": -1, "]": -1}


def split_call(text, start):
    """The comma-separated arguments of the call whose `(` ends at `start`,
    split at depth 0 only, or None when the call is not closed."""
    mask = tf_source.code_mask(text)
    items, depth, begin = [], 0, start
    for i in range(start, len(text)):
        char = text[i] if mask[i] else ""
        if depth == 0 and char in ",)":
            items.append(" ".join(text[begin:i].split()))
            begin = i + 1
            if char == ")":
                return [item for item in items if item]
        depth += DEPTH_STEP.get(char, 0)
    return None


def merge_arguments(body, name):
    """The arguments of `name = merge( ... )`, or None."""
    match = re.search(r"(?m)^[ \t]*" + re.escape(name) + r"[ \t]*=[ \t]*merge\(", body)
    return split_call(body, match.end()) if match else None


def local_body(text, name):
    """The value text of `name = ...` inside a locals block, up to the next local."""
    for _, body in tf_source.blocks(text, LOCALS_HEADER):
        match = re.search(r"(?m)^  %s[ \t]*=" % re.escape(name), body)
        if match:
            rest = body[match.end() :]
            nxt = re.search(r"(?m)^  [a-z_][a-z0-9_]*[ \t]*=", rest)
            return rest[: nxt.start()] if nxt else rest
    return None


def key_write(key):
    """A write of `key` as an HCL object key: bare or quoted, `=` or `:`."""
    return re.compile(r'(?<![\w.])"?(%s)"?\s*[=:](?!=)' % key)


CONTRACT_WRITE = key_write("|".join(CONTRACT_KEYS))
CONTRACT_REFERENCE = re.compile(r"\blocal\.(?:%s)\b" % "|".join(CONTRACT_LOCALS))
BARE_LOCAL = re.compile(r"local\.(\w+)")
LITERAL_MAP = re.compile(r"\{(?!\s*for\b).*\}", re.DOTALL)


def item_findings(where, item):
    found = ["%s sets %s directly; it must come only from locals.tf" % (where, m.group(1)) for m in CONTRACT_WRITE.finditer(item)]
    if not (BARE_LOCAL.fullmatch(item) or LITERAL_MAP.fullmatch(item)):
        found.append("%s merges `%s`, which is neither a bare local nor a literal map" % (where, item))
    return found


def other_local_finding(where, name, locals_text):
    value = local_body(locals_text, name)
    if value is None:
        return "%s merges local.%s, which this guard cannot read" % (where, name)
    if CONTRACT_WRITE.search(value) or CONTRACT_REFERENCE.search(value):
        return "%s merges local.%s, which redefines the AI mode contract" % (where, name)
    return None


def merge_findings(label, name, items, locals_text):
    """Every merged argument is a bare `local.x` or a literal map, the two
    contract locals each appear once, and nothing else carries a contract key
    or a contract local, so no later argument can override either key on one
    tier alone."""
    where = "%s: %s" % (label, name)
    found = [finding for item in items for finding in item_findings(where, item)]
    merged = [m.group(1) for m in map(BARE_LOCAL.fullmatch, items) if m]
    found += [
        "%s merges local.%s %d times, expected exactly once as a bare argument" % (where, wanted, merged.count(wanted))
        for wanted in CONTRACT_LOCALS
        if merged.count(wanted) != 1
    ]
    others = (other_local_finding(where, other, locals_text) for other in sorted(set(merged) - set(CONTRACT_LOCALS)))
    return found + [finding for finding in others if finding]

def compute_findings(label, main_text, locals_text):
    computes = [body for m, body in tf_source.blocks(main_text, MODULE_HEADER) if m.group("first") == "compute"]
    if len(computes) != 1:
        return ['%s: found %d module "compute" blocks, expected exactly 1' % (label, len(computes))]
    found = []
    for name in ENVIRONMENTS:
        items = merge_arguments(computes[0], name)
        if items is None:
            found.append("%s: %s is not a literal merge(...)" % (label, name))
        else:
            found += merge_findings(label, name, items, locals_text)
    return found


class TreeTests(unittest.TestCase):
    def test_web_and_api_merge_one_contract(self):
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root):
                self.assertEqual(
                    compute_findings(root, SOURCES[root + "/main.tf"], SOURCES[root + "/locals.tf"]), []
                )

    def test_contract_keys_are_defined_once_each(self):
        for key in CONTRACT_KEYS:
            writers = sorted(
                "%s:%d" % (path, text.count("\n", 0, m.start()) + 1)
                for path, text in SOURCES.items()
                for m in key_write(key).finditer(text)
            )
            self.assertEqual(
                [w.split(":")[0] for w in writers],
                [root + "/locals.tf" for root in WORKLOAD_ROOTS],
                "%s must be written exactly once per workload root, in locals.tf: %s" % (key, writers),
            )

    def test_provider_order_is_preserved(self):
        for root in WORKLOAD_ROOTS:
            text = SOURCES[root + "/locals.tf"]
            value = " ".join((local_body(text, "effective_byo_ai_providers") or "").split())
            self.assertEqual(value, "local.ai_saas ? [] : distinct(var.byo_ai_providers)", root)
            self.assertIn("providers = sort(local.effective_byo_ai_providers)", " ".join(text.split()), root)

    def test_byo_api_needs_the_deploy_gate(self):
        bodies = []
        for root in WORKLOAD_ROOTS:
            body = [
                b
                for m, b in tf_source.blocks(SOURCES[root + "/variables.tf"], VARIABLE_HEADER)
                if m.group("first") == "enable_byo_api"
            ]
            self.assertEqual(len(body), 1, root)
            flat = " ".join(body[0].split())
            self.assertIn("default = false", flat, root)
            self.assertIn('var.enable_byo_api || var.ai_mode != "byo-api"', flat, root)
            bodies.append(flat)
        self.assertEqual(bodies[0], bodies[1], "the workload roots declare enable_byo_api differently")


LOCALS = """
locals {
  ai_mode_env_vars = { CNA_AI_MODE = var.ai_mode }
  byo_ai_env_vars  = { CNA_BYO_AI_PROVIDERS = "[]" }
  bedrock_env_vars = { CNA_BEDROCK_MODEL_ID = "x" }
  sneaky_env_vars  = { CNA_AI_MODE = "saas" }
}
"""

GOOD = """
module "compute" {
  api_environment = merge(
    { AWS_REGION = var.region },
    local.bedrock_env_vars,
    local.ai_mode_env_vars,
    local.byo_ai_env_vars,
  )
  web_environment = merge(
    { AWS_REGION = var.region },
    local.ai_mode_env_vars,
    local.byo_ai_env_vars,
  )
}
"""


class GuardTests(unittest.TestCase):
    def assert_caught(self, text, fragment):
        result = compute_findings("synthetic.tf", text, LOCALS)
        self.assertTrue(any(fragment in item for item in result), result)

    def test_good_shape_passes(self):
        self.assertEqual(compute_findings("synthetic.tf", GOOD, LOCALS), [])

    def test_missing_byo_contract_on_web_is_caught(self):
        bad = GOOD.replace("    local.byo_ai_env_vars,\n  )\n}", "  )\n}")
        self.assert_caught(bad, "web_environment merges local.byo_ai_env_vars 0 times")

    def test_conditional_contract_local_is_caught(self):
        bad = GOOD.replace(
            "    local.byo_ai_env_vars,\n  )\n}", '    var.ai_mode == "byo-api" ? local.byo_ai_env_vars : {},\n  )\n}'
        )
        self.assert_caught(bad, "web_environment merges local.byo_ai_env_vars 0 times")
        self.assert_caught(bad, "which is neither a bare local nor a literal map")

    def test_trailing_variable_map_is_caught(self):
        bad = GOOD.replace("    local.byo_ai_env_vars,\n  )\n}", "    local.byo_ai_env_vars,\n    var.web_extra_env,\n  )\n}")
        self.assert_caught(bad, "web_environment merges `var.web_extra_env`, which is neither")

    def test_literal_override_is_caught(self):
        bad = GOOD.replace("{ AWS_REGION = var.region },\n    local.ai_mode", '{ CNA_AI_MODE = "saas" },\n    local.ai_mode')
        self.assert_caught(bad, "web_environment sets CNA_AI_MODE directly")

    def test_trailing_quoted_and_colon_overrides_are_caught(self):
        for override in ('{ "CNA_AI_MODE" = "saas" }', '{ CNA_AI_MODE: "saas" }', '{ "CNA_BYO_AI_PROVIDERS": "[]" }'):
            with self.subTest(override=override):
                bad = GOOD.replace(
                    "    local.byo_ai_env_vars,\n  )\n}", "    local.byo_ai_env_vars,\n    %s,\n  )\n}" % override
                )
                self.assert_caught(bad, "web_environment sets CNA_")

    def test_quoted_writer_is_inventoried(self):
        self.assertTrue(key_write("CNA_AI_MODE").search('x = { "CNA_AI_MODE" = "saas" }'))
        self.assertTrue(key_write("CNA_AI_MODE").search("x = { CNA_AI_MODE: 1 }"))
        self.assertFalse(key_write("CNA_AI_MODE").search('x = local.y["CNA_AI_MODE"] == "saas"'))

    def test_local_wrapping_a_contract_local_is_caught(self):
        locals_text = LOCALS.rstrip()[:-1] + "  wrapped_env_vars = merge(local.ai_mode_env_vars, {})\n}\n"
        bad = GOOD.replace("local.bedrock_env_vars,", "local.wrapped_env_vars,")
        result = compute_findings("synthetic.tf", bad, locals_text)
        self.assertTrue(any("merges local.wrapped_env_vars, which redefines" in r for r in result), result)

    def test_redefining_local_is_caught(self):
        bad = GOOD.replace("local.bedrock_env_vars,", "local.sneaky_env_vars,")
        self.assert_caught(bad, "api_environment merges local.sneaky_env_vars, which redefines")

    def test_non_merge_is_caught(self):
        bad = GOOD.replace("web_environment = merge(", "web_environment = tomap(")
        self.assert_caught(bad, "web_environment is not a literal merge(...)")


if __name__ == "__main__":
    unittest.main()
