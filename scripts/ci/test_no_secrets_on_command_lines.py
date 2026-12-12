"""Offline guard: no credential may reach a command line in a workflow.

A port of the Azure appliance's `scripts/ci/test_no_secrets_on_command_lines.py`
(AZURE ARCH-19, Azure issue #62, Azure PR #89), adapted to the AWS CLI. Board
issue AWS #127.

**This guard is PREVENTIVE. It fixed nothing, because nothing was broken.**
When it was added, every `${{ secrets.* }}` reference in `.github/workflows/`
was an `env:` or `with:` binding rather than an interpolation inside a `run:`
body, and no command line carried `--secret-string`, `--secret-binary`,
`--master-user-password`, `--password`, `--token` or `--client-secret` with a
value. Do not read this file as the record of a defect here. Its point is that
nothing stopped the next change from introducing the shape, exactly as it had
been introduced and then removed on the Azure side.

Why the shape matters. `${{ }}` is textual substitution performed before the
shell runs, so GitHub writes a script file on the runner containing the secret,
and the value then sits in the process argument list. `/proc/<pid>/cmdline` is
world-readable, so any uid on the host can read it for the life of the process,
and it is what a `ps` snapshot, a process-auditing agent or a diagnostic
collector captures. Log masking does not help: the exposure is the process table
and the on-disk script, not the log. Binding the value to the step's `env:` and
reading it as a variable removes that exposure. It does NOT defend against a
process running as the same uid, which can read the environment too.

CLAUDE.md states the rule this guard enforces: secrets travel "GitHub secrets ->
OIDC / AWS Secrets Manager -> `TF_VAR_*` env or container secrets. Never as
`-var` on a command line, never in a dispatch input, never committed."

What this guard asserts, over every `run:` body in `.github/workflows`:

1. No credential-shaped `${{ secrets.NAME }}` is interpolated into a shell body.
   "Credential-shaped" is the name matching TOKEN, PASSWORD, PASSWD, SECRET,
   KEY, CREDENTIAL, PAT or HASH. `AWS_ACCOUNT_ID`, `AWS_DEPLOY_ROLE_ARN` and
   `CNA_PUBLISH_BUCKET` are identifiers, not credentials, and are not matched:
   none of them authenticates anything on its own.
2. None of the AWS CLI flags that carry a credential value appears at all:
   --secret-string, --secret-binary, --master-user-password,
   --new-master-user-password, --password, --auth-token,
   --authentication-token, --token, --client-secret, and --value on
   `aws ssm put-parameter`. `--password-stdin` is the safe form and is
   accepted; so is a value that is an AWS CLI `file://` or `fileb://`
   indirection, or a Secrets Manager ARN reference, because each keeps the
   value out of argv.

   The exemption is tested against the flag's OWN value, not the rest of the
   command. That is a deliberate divergence from the Azure original, which
   searches the whole remainder: `aws secretsmanager put-secret-value
   --secret-string "$V" --secret-id arn:aws:secretsmanager:...` is the
   ordinary shape of a Secrets Manager write, and under a whole-remainder
   search the `--secret-id` ARN excuses the plaintext `--secret-string`.

   That over-reach has since been fixed on the Azure side (Azure #90, Azure
   PR #93), which asked this repository two questions back (AWS #133). Both
   are answered here rather than left behind in a closed issue:

   * **Does any flag above take more than one value, or a `name=value`
     pair?** No. Azure's `_flag_value` now returns a LIST and splits each
     value on commas, because `az containerapp --secrets` takes a
     space-delimited set of pairs, each shaped
     `<NAME>=keyvaultref:<URI>,identityref:<ID>`, so judging only the first
     token would exempt the rest. Every flag in `CREDENTIAL_FLAGS` here takes
     exactly one scalar: `--secret-string`, `--secret-binary`,
     `--master-user-password`, `--new-master-user-password`, `--password`,
     `--auth-token`, `--authentication-token`, `--token`, `--client-secret`,
     and `--value` on `aws ssm put-parameter`. Against a single-value grammar
     the list handling buys nothing, so it is deliberately NOT ported. Port
     it the day a multi-value credential flag joins the list.
   * **Is the `^` anchor on `SAFE_VALUE_PREFIX` load-bearing?** Yes, and it is
     now asserted. `_flag_value` returns one token and the exemption calls
     `.search()` on it, so an unanchored pattern would exempt any value
     merely CONTAINING a reference — `"$V"file://x` — instead of one that
     starts with it. Azure's `re.match` had a second line of defence that
     `.search` does not, which is how the weak spot was found there; here the
     anchor is the only one, so `SafeValuePrefixTests` pins it.

Scope and deliberate exclusions, recorded rather than silently excused:

* `.github/workflows/*.yml` and `*.yaml` only. GitHub runs either extension, and
  a guard that globbed one would be bypassed by the other.
* `scripts/Initialize-CnaAwsGitHubSecrets.ps1` and
  `scripts/New-CnaAwsAssessmentRole.ps1` are NOT in scope. They run on an
  operator's own machine rather than on a shared runner, so an argv exposure
  there is local to the person already holding the value.
* `--value` IS carried over, scoped by `VALUE_FLAG_COMMANDS` to
  `aws ssm put-parameter`, the AWS counterpart of `az keyvault secret set
  --value`. It must stay scoped: `210-deploy.yml` legitimately runs
  `pipx environment --value PIPX_BIN_DIR`, which carries no credential, and a
  guard that cries wolf gets disabled. A first draft of this port dropped the
  flag entirely on the wrong reasoning that AWS has no equivalent.
* The Azure guard's migration-manifest assertions (`mktemp`, the `--yaml`
  manifest, the EXIT trap) are not ported: there is no Container Apps job here,
  and no workflow in this repository writes a secret-bearing manifest to disk.
  If one ever does, port those assertions too.
* `scripts/ci/test_workflow_regressions.py` already forbids a credential on a
  `curl` command line (`-H Authorization:`, `-u`; board AWS ARCH-22). That guard
  and this one do not overlap: it looks at curl's own flags, this one at
  `${{ secrets.* }}` interpolation and the AWS CLI's credential flags.

Comment lines are stripped before matching, so the explanatory comments at the
call sites (which necessarily quote the forbidden forms) are not findings, and a
commented-out command is not a finding either: it does not run.

The negative fixtures below are not decoration. A guard that passes on an empty
set is worse than no guard, so `test_there_are_run_bodies_to_check` fails if the
parser stops seeing the workflows, and `GuardCatchesRegressionTests` proves each
pattern still fires.

No cloud, no network, Python standard library plus PyYAML (which CI already
installs for the other workflow guards).
"""

import re
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"

#: A GitHub secret whose NAME says it is a credential. Matched anywhere in the
#: name, so DOCKERHUB_TOKEN, CNA_CREDENTIAL_ENCRYPTION_KEY and
#: GH_APP_PRIVATE_KEY all match, while AWS_DEPLOY_ROLE_ARN, CNA_AWS_ROLE_ARN,
#: CNA_PUBLISH_BUCKET and GH_APP_ID do not.
CREDENTIAL_NAME = re.compile(
    r"(TOKEN|PASSWORD|PASSWD|SECRET|KEY|CREDENTIAL|PAT|HASH)", re.IGNORECASE
)
SECRET_INTERPOLATION = re.compile(r"\$\{\{\s*secrets\.([A-Za-z0-9_]+)\s*\}\}")

#: AWS CLI (and docker) flags that take a credential as their value. Each has a
#: documented alternative that keeps the value out of argv: an environment
#: variable, stdin, or a `file://` / `fileb://` indirection.
#:
#: `--password-stdin` is NOT one of them: it is the safe form, and both
#: `docker login` call sites in this repository already use it. The pattern
#: below requires a trailing boundary that `-stdin` does not satisfy, and the
#: same boundary keeps `--secrets-file` or `--password-file` from matching.
CREDENTIAL_FLAGS = (
    "--secret-string",
    "--secret-binary",
    "--master-user-password",
    "--new-master-user-password",
    "--password",
    # ElastiCache's flag is `--auth-token`. `--authentication-token` is
    # Transfer Family's. Both are listed: the first review of this file caught
    # that only the second had been written, so the flag that exists was the
    # one not covered.
    "--auth-token",
    "--authentication-token",
    "--token",
    "--client-secret",
    # `aws ssm put-parameter --type SecureString --value <the secret>` is the
    # AWS counterpart of `az keyvault secret set --value`, which the Azure
    # guard lists. Scoped to the command that means it, because
    # `210-deploy.yml` legitimately runs `pipx environment --value
    # PIPX_BIN_DIR`, which carries no credential. Scoping is the Azure guard's
    # own mechanism (`VALUE_FLAG_COMMANDS`); dropping the flag outright, as a
    # first draft of this port did, left a real AWS shape uncovered.
    "--value",
)
CREDENTIAL_FLAG = re.compile(
    r"(?<![A-Za-z0-9_-])("
    + "|".join(re.escape(flag) for flag in CREDENTIAL_FLAGS)
    + r")(?![A-Za-z0-9_-])"
)
#: `--value` only means a credential on these commands.
VALUE_FLAG_COMMANDS = ("aws ssm put-parameter",)

#: A value that is a *reference* carries no credential. `file://` and `fileb://`
#: are the AWS CLI's own documented indirection forms, and a Secrets Manager ARN
#: names a secret rather than holding one. This is the chain CLAUDE.md mandates,
#: so a flag whose value is one of these is correct, not a finding.
#:
#: Tested against the flag's OWN value only — see `_flag_value`. Scanning the
#: rest of the command, as the Azure original does, is near-blanket for the
#: first flag on this list: `aws secretsmanager put-secret-value
#: --secret-string "$V" --secret-id arn:aws:secretsmanager:...` carries a
#: plaintext credential AND an ARN, and the ARN would excuse it.
SAFE_VALUE_PREFIX = re.compile(r"^(fileb?://|arn:aws[a-z-]*:secretsmanager:)")


def strip_comments(body):
    """Drop shell comments, whole-line and trailing.

    Trailing comments are cut too, so a real command carrying an explanatory
    `# ... --secret-string ...` is not a false positive. Cutting one cannot hide
    a finding: the comment starts after the command text, which is still
    matched. The scan is quote-aware and requires whitespace before the `#`, so
    neither `"a # b"` nor a URL fragment is mistaken for a comment.
    """
    kept = []
    for line in body.splitlines():
        if line.lstrip().startswith("#"):
            continue
        kept.append(_drop_trailing_comment(line))
    return "\n".join(kept)


def _drop_trailing_comment(line):
    quote = None
    for index, char in enumerate(line):
        if quote:
            if char == quote:
                quote = None
            continue
        if char in "'\"":
            quote = char
        elif char == "#" and index > 0 and line[index - 1].isspace():
            return line[:index].rstrip()
    return line


def iter_run_bodies(sources):
    """Yield (label, run-body) for every step that has one.

    `sources` maps a workflow file name to its YAML text, so the repository
    tests and the synthetic negative tests below share one code path.
    """
    for name, text in sources.items():
        document = yaml.safe_load(text)
        if not isinstance(document, dict):
            continue
        for job_name, job in (document.get("jobs") or {}).items():
            if not isinstance(job, dict):
                continue
            for index, step in enumerate(job.get("steps") or []):
                if not isinstance(step, dict):
                    continue
                body = step.get("run")
                if isinstance(body, str):
                    yield f"{name}:{job_name}:step[{index}]", body


def _flag_value(code, position):
    """This flag's OWN value: the `=value` form, or the next token.

    Line continuations and blank continuation lines are stepped over, so a
    value written on the following line still belongs to this flag. Nothing
    beyond that one token is returned. The Azure original returns the rest of
    the command, which lets a reference anywhere later excuse a plaintext
    credential earlier — `--secret-string "$V" --secret-id arn:aws:...` being
    the ordinary shape of a Secrets Manager write.

    Surrounding quotes are stripped so `"file://$F"` and `file://"$F"` read the
    same.
    """
    rest = code[position:]
    if rest.startswith("="):
        rest = rest[1:]
    else:
        # Step over whitespace and line continuations to the next token.
        rest = re.sub(r"^(?:[ \t]*\\?\r?\n)*[ \t]*", "", rest)
        if rest.startswith("="):
            rest = rest[1:]
    token = re.split(r"\s", rest.lstrip(), maxsplit=1)[0]
    return token.replace('"', "").replace("'", "")


def command_line_findings(sources):
    """Credentials reaching a command line. Empty means clean."""
    findings = []
    for label, body in iter_run_bodies(sources):
        code = strip_comments(body)
        for match in SECRET_INTERPOLATION.finditer(code):
            name = match.group(1)
            if not CREDENTIAL_NAME.search(name):
                continue
            findings.append(
                f"{label}: interpolates ${{{{ secrets.{name} }}}} into a shell "
                "body. GitHub substitutes it before the shell runs, so the "
                "value lands in the runner's script file and in argv, where "
                "/proc/<pid>/cmdline exposes it to every uid on the host. Bind "
                "it to the step's `env:` and read it as a variable, or pass it "
                "in a file."
            )
        for match in CREDENTIAL_FLAG.finditer(code):
            flag = match.group(1)
            line = code[: match.start()].count("\n") + 1
            if flag == "--value" and not any(
                command in code for command in VALUE_FLAG_COMMANDS
            ):
                # `--value` is a credential only on the commands that mean it.
                continue
            if SAFE_VALUE_PREFIX.search(_flag_value(code, match.end())):
                # A reference, not a credential: the chain CLAUDE.md asks for,
                # so it must not be blocked.
                continue
            findings.append(
                f"{label}: line {line} passes `{flag}` on a command line. Every "
                "credential-bearing flag has an alternative that keeps the "
                "value out of argv (an environment variable, --password-stdin, "
                "or an AWS CLI file:// / fileb:// indirection)."
            )
    return findings


def workflow_sources():
    # Both extensions: GitHub runs `.yaml` as readily as `.yml`, and a guard
    # that globbed only one would be silently bypassed by the other.
    paths = sorted(list(WORKFLOWS.glob("*.yml")) + list(WORKFLOWS.glob("*.yaml")))
    return {path.name: path.read_text(encoding="utf-8") for path in paths}


# ── The repository as it stands ──────────────────────────────────────────────
class RepositoryTests(unittest.TestCase):
    def test_no_credential_reaches_a_command_line(self):
        findings = command_line_findings(workflow_sources())
        self.assertEqual([], findings, "\n".join(["AWS #127:", *findings]))

    def test_there_are_run_bodies_to_check(self):
        """Without this, the assertion above could pass on an empty set."""
        self.assertGreater(len(list(iter_run_bodies(workflow_sources()))), 20)

    def test_the_safe_value_prefix_is_anchored(self):
        """AWS #133 item 2: the `^` is the only thing holding this exemption.

        `_flag_value` returns a single token and the exemption calls
        `.search()` on it. Drop the anchor and `.search` exempts any value
        that merely CONTAINS a reference — `"$V"file://x` after quote
        stripping — which is a plaintext credential with a reference glued to
        it. Azure's `re.match` fails safe without the anchor; `.search` does
        not, so the anchor is asserted rather than assumed.
        """
        self.assertTrue(
            SAFE_VALUE_PREFIX.pattern.startswith("^"),
            f"SAFE_VALUE_PREFIX must stay `^`-anchored; got {SAFE_VALUE_PREFIX.pattern!r}",
        )

    def test_a_reference_glued_onto_a_plaintext_value_is_still_a_finding(self):
        """The behaviour the anchor buys, pinned independently of the regex."""
        findings = command_line_findings(
            wrap('aws secretsmanager put-secret-value --secret-string "$V"file://x')
        )
        self.assertTrue(
            any("--secret-string" in finding for finding in findings),
            f"expected a finding; got {findings!r}",
        )

    def test_every_workflow_file_parsed(self):
        """A YAML file that failed to parse would silently contribute nothing."""
        sources = workflow_sources()
        self.assertGreaterEqual(len(sources), 10)
        for name, text in sources.items():
            with self.subTest(workflow=name):
                self.assertIsInstance(yaml.safe_load(text), dict)


# ── The guard catches what it is for ─────────────────────────────────────────
def wrap(body):
    """A minimal workflow carrying one run body."""
    indented = "\n".join("            " + line for line in body.splitlines())
    return {
        "w.yml": "on: push\njobs:\n  j:\n    steps:\n      - run: |\n" + indented + "\n"
    }


class GuardCatchesRegressionTests(unittest.TestCase):
    def assertFinding(self, sources, needle):
        findings = command_line_findings(sources)
        self.assertTrue(
            any(needle in finding for finding in findings),
            f"expected a finding containing {needle!r}; got {findings!r}",
        )

    def assertClean(self, sources):
        self.assertEqual([], command_line_findings(sources))

    # --- the interpolation half ---------------------------------------------

    def test_catches_a_token_interpolation_on_its_own(self):
        self.assertFinding(
            wrap('FOO="${{ secrets.DOCKERHUB_TOKEN }}"'), "secrets.DOCKERHUB_TOKEN"
        )

    def test_catches_the_encryption_key_interpolation(self):
        self.assertFinding(
            wrap('export K="${{ secrets.CNA_CREDENTIAL_ENCRYPTION_KEY }}"'),
            "CNA_CREDENTIAL_ENCRYPTION_KEY",
        )

    def test_catches_an_app_private_key_interpolation(self):
        self.assertFinding(
            wrap('printf %s "${{ secrets.GH_APP_PRIVATE_KEY }}" > k.pem'),
            "GH_APP_PRIVATE_KEY",
        )

    def test_catches_the_db_admin_password_interpolation(self):
        self.assertFinding(
            wrap('P="${{ secrets.CNA_POSTGRES_ADMIN_PASSWORD }}"'),
            "CNA_POSTGRES_ADMIN_PASSWORD",
        )

    def test_whitespace_inside_the_expression_does_not_hide_it(self):
        self.assertFinding(wrap('X="${{   secrets.DOCKERHUB_TOKEN   }}"'), "TOKEN")

    def test_a_role_arn_is_an_identifier_not_a_credential(self):
        self.assertClean(wrap('ROLE="${{ secrets.AWS_DEPLOY_ROLE_ARN }}"'))

    def test_an_app_id_is_an_identifier_not_a_credential(self):
        self.assertClean(wrap('APP_ID="${{ secrets.GH_APP_ID }}"'))

    def test_a_bucket_name_is_an_identifier_not_a_credential(self):
        self.assertClean(wrap('B="${{ secrets.CNA_PUBLISH_BUCKET }}"'))

    def test_a_credential_read_from_the_step_env_is_accepted(self):
        self.assertClean(wrap('printf %s "$DOCKERHUB_TOKEN" > "$F"'))

    # --- the flag half -------------------------------------------------------

    def test_catches_a_secret_string_on_the_command_line(self):
        self.assertFinding(
            wrap('aws secretsmanager put-secret-value --secret-id s --secret-string "$V"'),
            "--secret-string",
        )

    def test_catches_a_secret_binary_on_the_command_line(self):
        self.assertFinding(
            wrap('aws secretsmanager create-secret --name n --secret-binary "$B"'),
            "--secret-binary",
        )

    def test_catches_an_rds_master_user_password(self):
        self.assertFinding(
            wrap('aws rds create-db-instance --master-user-password "$PG_PASSWORD"'),
            "--master-user-password",
        )

    def test_catches_an_rds_password_rotation(self):
        self.assertFinding(
            wrap('aws rds modify-db-instance --new-master-user-password "$P"'),
            "--new-master-user-password",
        )

    def test_catches_a_bare_password_flag(self):
        self.assertFinding(wrap('docker login -u u --password "$T"'), "--password")

    def test_catches_a_token_flag(self):
        self.assertFinding(wrap('some-cli auth --token "$GH_TOKEN"'), "--token")

    def test_catches_a_client_secret(self):
        self.assertFinding(wrap('some-cli login --client-secret "$S"'), "--client-secret")

    def test_catches_an_elasticache_auth_token(self):
        """ElastiCache's real flag. Listing only the longer name missed it."""
        self.assertFinding(
            wrap('aws elasticache create-replication-group --auth-token "$A"'),
            "--auth-token",
        )

    def test_catches_a_transfer_family_authentication_token(self):
        self.assertFinding(
            wrap('aws transfer x --authentication-token "$A"'),
            "--authentication-token",
        )

    def test_catches_an_ssm_secure_string_parameter_value(self):
        """The AWS counterpart of `az keyvault secret set --value`."""
        self.assertFinding(
            wrap('aws ssm put-parameter --name /k --type SecureString --value "$V"'),
            "--value",
        )

    def test_password_stdin_is_the_safe_form_and_is_accepted(self):
        self.assertClean(
            wrap(
                'echo "$DOCKERHUB_TOKEN" | docker login docker.io '
                '--username "$DOCKERHUB_NAMESPACE" --password-stdin'
            )
        )

    def test_a_longer_flag_that_merely_starts_the_same_is_not_a_finding(self):
        self.assertClean(wrap("tool --password-file ./a"))
        self.assertClean(wrap("tool --token-file ./a"))
        self.assertClean(wrap("tool --secret-string-file ./a"))

    def test_a_flag_that_merely_ends_the_same_is_not_a_finding(self):
        self.assertClean(wrap("tool --no-password 1"))

    def test_the_pipx_value_flag_is_not_a_credential_flag(self):
        """`--value` is on the Azure list and deliberately not on this one."""
        self.assertClean(
            wrap('PIPX_BIN_DIR="$(pipx environment --value PIPX_BIN_DIR)"')
        )

    def test_extra_whitespace_does_not_hide_the_flag(self):
        self.assertFinding(
            wrap('aws secretsmanager put-secret-value     --secret-string   "$V"'),
            "--secret-string",
        )

    def test_a_flag_on_its_own_continuation_line_is_still_found(self):
        self.assertFinding(
            wrap('aws secretsmanager put-secret-value \\\n  --secret-string "$V"'),
            "--secret-string",
        )

    def test_a_flag_spelled_with_an_equals_sign_is_still_found(self):
        self.assertFinding(wrap('aws x --secret-string="$V"'), "--secret-string")

    # --- the safe indirection forms -----------------------------------------

    def test_a_file_indirection_is_the_mandated_chain_not_a_finding(self):
        self.assertClean(
            wrap('aws secretsmanager put-secret-value --secret-id s --secret-string file://"$F"')
        )

    def test_a_fileb_indirection_is_not_a_finding(self):
        self.assertClean(
            wrap('aws secretsmanager create-secret --name n --secret-binary fileb://./blob')
        )

    def test_a_secrets_manager_arn_reference_is_not_a_finding(self):
        self.assertClean(
            wrap(
                "aws secretsmanager put-secret-value --secret-string "
                "arn:aws:secretsmanager:us-east-1:111122223333:secret:cna/db"
            )
        )

    def test_a_reference_on_a_LATER_flag_does_not_excuse_an_earlier_value(self):
        """The exemption reads this flag's own value, not the rest of the line.

        `--secret-id <arn>` is the ordinary shape of every Secrets Manager
        write, so a whole-remainder search — which is what the Azure original
        does — would excuse the plaintext `--secret-string` beside it.
        """
        self.assertFinding(
            wrap(
                "aws secretsmanager put-secret-value --secret-string \"$V\" "
                "--secret-id arn:aws:secretsmanager:us-east-1:111122223333:secret:cna/db"
            ),
            "--secret-string",
        )

    def test_a_later_cli_input_json_does_not_excuse_a_plaintext_password(self):
        self.assertFinding(
            wrap('aws rds modify-db-instance --master-user-password "$P" --cli-input-json file://in.json'),
            "--master-user-password",
        )

    def test_an_indirection_on_a_continuation_line_is_not_a_finding(self):
        self.assertClean(
            wrap(
                "aws secretsmanager put-secret-value \\\n"
                "  --secret-string \\\n"
                '  file://"$F"'
            )
        )

    def test_a_real_value_on_the_same_flag_is_still_a_finding(self):
        self.assertFinding(
            wrap('aws secretsmanager put-secret-value --secret-string "$DB_URL"'),
            "--secret-string",
        )

    # --- comments ------------------------------------------------------------

    def test_a_whole_line_comment_is_not_a_finding(self):
        self.assertClean(
            wrap('# it used to say --secret-string "${{ secrets.DOCKERHUB_TOKEN }}"')
        )

    def test_an_indented_comment_is_not_a_finding(self):
        self.assertClean(wrap('    #   --master-user-password "$PG_PASSWORD"'))

    def test_a_trailing_comment_mentioning_a_flag_is_not_a_finding(self):
        self.assertClean(
            wrap('aws rds describe-db-instances  # no --master-user-password any more')
        )

    def test_a_hash_inside_a_quoted_string_is_not_a_comment(self):
        self.assertFinding(wrap('aws x --secret-string "abc#def"'), "--secret-string")

    # --- the parser itself ---------------------------------------------------

    def test_a_step_without_a_run_body_is_skipped_not_crashed(self):
        source = {
            "w.yml": "on: push\njobs:\n  j:\n    steps:\n"
            "      - uses: actions/checkout@v5\n"
            '      - run: aws x --secret-string "$V"\n'
        }
        self.assertEqual(1, len(command_line_findings(source)))

    def test_every_job_is_scanned_not_only_the_first(self):
        source = {
            "w.yml": "on: push\njobs:\n"
            "  a:\n    steps:\n      - run: echo ok\n"
            '  b:\n    steps:\n      - run: aws x --secret-string "$V"\n'
        }
        self.assertEqual(1, len(command_line_findings(source)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
