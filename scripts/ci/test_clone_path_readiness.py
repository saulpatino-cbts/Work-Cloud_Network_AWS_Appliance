"""Offline guard: a fresh customer clone can reach its first deploy.

Board AWS R-001, R-002, R-003, R-008, T-105 and T-106. Four contracts, each
asserted over the real tree and then shown to fail on a mutated copy:

1. The clone preflight (scripts/Test-CnaAwsClonePreflight.ps1) is read-only.
   It may call only allow-listed AWS describe/get operations and GitHub GETs
   or list commands, it writes no file, and every AWS and gh invocation goes
   through its read-only wrapper. It exits non-zero when a check failed.
2. Runtime secrets AWS can mint are generated inside the deployment
   (R-008): each workload root generates the RDS master password, the Auth.js
   secret and the credential-encryption key, the GitHub secrets are optional
   overrides only, and the modules are fed the resolved locals, never the raw
   variables. The roots stay byte-identical in this respect.
3. The workflows treat those three secrets as optional and still require the
   externally issued ones (the Entra client secret and the Docker Hub token).
4. The bootstrap-created deploy identity is adopted by import blocks in each
   workload root (T-105), and the addresses imported are ones 330 already
   keeps out of a destroy, so adoption and teardown agree.

No Terraform, no cloud, Python standard library only: it reads the tree as text.
"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PREFLIGHT = ROOT / "scripts" / "Test-CnaAwsClonePreflight.ps1"
WORKFLOWS = ROOT / ".github" / "workflows"
ENVIRONMENTS = ROOT / "infra" / "terraform" / "environments"
WORKLOAD_ROOTS = (ENVIRONMENTS / "dev" / "workload", ENVIRONMENTS / "prod" / "workload")

# The AWS CLI operations the preflight is allowed to call. Every one is a read.
READ_ONLY_AWS_OPERATIONS = {
    "sts get-caller-identity",
    "ec2 describe-regions",
    "acm describe-certificate",
}
READ_VERB = re.compile(r"^(get|describe|list)-")

# PowerShell cmdlets that write to disk or to the environment.
WRITING_CMDLETS = (
    "Set-Content", "Add-Content", "Out-File", "New-Item", "Remove-Item",
    "Copy-Item", "Move-Item", "Rename-Item", "Set-Item", "Export-Csv",
    "Export-Clixml", "Start-Process", "Invoke-WebRequest", "Invoke-RestMethod",
)

# (GitHub secret, Terraform variable, root local, generator resource address)
GENERATED_SECRETS = (
    ("CNA_POSTGRES_ADMIN_PASSWORD", "db_admin_password", "db_admin_password", "random_password.db_admin"),
    ("CNA_NEXTAUTH_SECRET", "nextauth_secret", "nextauth_secret", "random_bytes.nextauth_secret"),
    ("CNA_CREDENTIAL_ENCRYPTION_KEY", "credential_encryption_key", "credential_encryption_key",
     "random_bytes.credential_encryption_key"),
)
EXTERNALLY_ISSUED_SECRETS = ("CNA_ENTRA_CLIENT_SECRET", "DOCKERHUB_TOKEN")

# module.identity addresses the import blocks adopt.
IMPORTED_IDENTITY = (
    "module.identity.aws_iam_openid_connect_provider.github",
    "module.identity.aws_iam_role.github_deploy",
)


def _read(path):
    return path.read_text(encoding="utf-8")


def _ps_code(text):
    """The script with comments and comment-based help removed, so a word in a
    comment is never mistaken for a call."""
    text = re.sub(r"<#.*?#>", "", text, flags=re.S)
    return "\n".join(re.sub(r"(^|\s)#.*$", "", line) for line in text.splitlines())


def _function_body(code, name):
    match = re.search(rf"(?m)^function {re.escape(name)}\s*\{{", code)
    if not match:
        return None
    depth = 0
    for index in range(match.end() - 1, len(code)):
        if code[index] == "{":
            depth += 1
        elif code[index] == "}":
            depth -= 1
            if depth == 0:
                return code[match.start():index + 1]
    return None


def audit_preflight(text):
    """Findings that would let the preflight change something."""
    findings = []
    code = _ps_code(text)

    allowed = re.search(r"\$script:AllowedAwsOperations\s*=\s*@\((.*?)\)", code, flags=re.S)
    if not allowed:
        findings.append("no AWS operation allow-list")
    else:
        operations = set(re.findall(r'"([a-z0-9-]+ [a-z0-9-]+)"', allowed.group(1)))
        for operation in sorted(operations):
            if operation not in READ_ONLY_AWS_OPERATIONS or not READ_VERB.match(operation.split(" ")[1]):
                findings.append(f"AWS operation is not an allow-listed read: {operation}")

    aws_wrapper = _function_body(code, "Invoke-ReadOnlyAws") or ""
    gh_wrapper = _function_body(code, "Invoke-ReadOnlyGh") or ""
    if "AllowedAwsOperations -notcontains" not in aws_wrapper:
        findings.append("Invoke-ReadOnlyAws does not enforce the allow-list")
    for flag in ('"-X"', '"--method"', '"-f"', '"-F"', '"--field"', '"--input"'):
        if flag not in gh_wrapper:
            findings.append(f"Invoke-ReadOnlyGh does not refuse {flag}")
    outside = code.replace(aws_wrapper, "").replace(gh_wrapper, "")
    for line in outside.splitlines():
        if re.search(r"&\s*aws\s+@", line) or (re.search(r"&\s*aws\b", line) and "--version" not in line):
            findings.append(f"AWS CLI called outside the read-only wrapper: {line.strip()}")
        if re.search(r"&\s*gh\b", line) and "--version" not in line:
            findings.append(f"gh called outside the read-only wrapper: {line.strip()}")
        if re.search(r"\b(secret|variable)\s+(set|delete)\b", line):
            findings.append(f"GitHub write: {line.strip()}")
        for cmdlet in WRITING_CMDLETS:
            if re.search(rf"\b{re.escape(cmdlet)}\b", line):
                findings.append(f"writing cmdlet {cmdlet}: {line.strip()}")
        unquoted = re.sub(r"'[^'\n]*'", "''", re.sub(r'"[^"\n]*"', '""', line))
        if re.search(r"(^|[^2])>\s*[\"'$A-Za-z./]", unquoted):
            findings.append(f"redirection to a file: {line.strip()}")
    for call in re.findall(r"Invoke-ReadOnlyAws -Arguments @\(\"([a-z0-9-]+)\",\s*\"([a-z0-9-]+)\"", code):
        if " ".join(call) not in READ_ONLY_AWS_OPERATIONS:
            findings.append(f"AWS call not in the read-only set: {' '.join(call)}")
    if not re.search(r"(?m)^\s*exit 1\s*$", code):
        findings.append("never exits non-zero")
    if "$script:Failures.Count -gt 0" not in code:
        findings.append("exit status is not driven by the collected failures")
    return findings


def _block(text, header):
    match = re.search(header, text)
    if not match:
        return None
    start = text.index("{", match.start())
    depth = 0
    for index in range(start, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
    return None


def _hcl_code(text):
    return "\n".join(line.split("#", 1)[0] for line in text.splitlines())


def audit_generated_secrets(root_files):
    """Findings about one workload root. root_files maps file name to text."""
    findings = []
    secrets_tf = _hcl_code(root_files.get("secrets.tf", ""))
    main_tf = _hcl_code(root_files.get("main.tf", ""))
    variables_tf = _hcl_code(root_files.get("variables.tf", ""))
    providers_tf = _hcl_code(root_files.get("providers.tf", ""))
    if not re.search(r'random\s*=\s*\{[^}]*source\s*=\s*"hashicorp/random"', providers_tf):
        findings.append("hashicorp/random is not a declared root provider")

    db = _block(secrets_tf, r'resource\s+"random_password"\s+"db_admin"')
    if db is None:
        findings.append("random_password.db_admin missing")
    else:
        if not re.search(r"special\s*=\s*false", db):
            findings.append("random_password.db_admin must be alphanumeric (special = false)")
        length = re.search(r"length\s*=\s*(\d+)", db)
        if not length or int(length.group(1)) < 24:
            findings.append("random_password.db_admin shorter than 24")
        if "keepers" in db:
            findings.append("random_password.db_admin has keepers; a keeper change regenerates it")
    for name in ("nextauth_secret", "credential_encryption_key"):
        body = _block(secrets_tf, rf'resource\s+"random_bytes"\s+"{name}"')
        if body is None:
            findings.append(f"random_bytes.{name} missing")
            continue
        if not re.search(r"length\s*=\s*32\b", body):
            findings.append(f"random_bytes.{name} must be 32 bytes")
        if "keepers" in body:
            findings.append(f"random_bytes.{name} has keepers; a keeper change regenerates it")

    for secret, variable, local, generator in GENERATED_SECRETS:
        attribute = "result" if generator.startswith("random_password") else "base64"
        expected = (
            rf'{re.escape(local)}\s*=\s*var\.{re.escape(variable)}\s*!=\s*""\s*\?\s*'
            rf"var\.{re.escape(variable)}\s*:\s*{re.escape(generator)}\.{attribute}"
        )
        if not re.search(expected, secrets_tf):
            findings.append(f"local.{local} does not prefer a supplied {secret} and fall back to {generator}")
        declaration = _block(variables_tf, rf'variable\s+"{variable}"')
        if declaration is None:
            findings.append(f"variable {variable} missing")
        else:
            if not re.search(r'default\s*=\s*""', declaration):
                findings.append(f"variable {variable} must default to empty (optional override)")
            if not re.search(r"sensitive\s*=\s*true", declaration):
                findings.append(f"variable {variable} must be sensitive")
        if re.search(rf"=\s*var\.{re.escape(variable)}\b", main_tf):
            findings.append(f"main.tf passes var.{variable} straight to a module instead of local.{local}")
        if not re.search(rf"=\s*local\.{re.escape(local)}\b", main_tf):
            findings.append(f"main.tf never passes local.{local} to a module")
    return findings


def _root_files(root):
    return {path.name: _read(path) for path in root.glob("*.tf")}


def _step(workflow_text, name_pattern):
    """The text of the first workflow step whose name matches, up to the next step."""
    match = re.search(rf"(?m)^(\s*)- name: {name_pattern}.*$", workflow_text)
    if not match:
        return None
    indent = match.group(1)
    rest = workflow_text[match.end():]
    end = re.search(rf"(?m)^{indent}- (name|uses|run):", rest)
    return workflow_text[match.start(): match.end() + (end.start() if end else len(rest))]


def audit_workflow_secret_requirements(prereqs, deploy, bootstrap):
    findings = []
    check_lines = re.findall(r'(?m)^\s*check_secret "([A-Z0-9_]+)"\s+"[^"]*"(.*)$', prereqs)
    scopes = {name: rest.strip() for name, rest in check_lines}
    for secret, *_ in GENERATED_SECRETS:
        if secret in scopes and not scopes[secret]:
            findings.append(f"100 still requires the generated {secret}")
    for secret in EXTERNALLY_ISSUED_SECRETS:
        if secret not in scopes or scopes[secret]:
            findings.append(f"100 no longer requires the externally issued {secret}")
    step = _step(deploy, r".*PostgreSQL password")
    if step is None:
        findings.append("210 has no PostgreSQL password override check")
    else:
        empty_branch = re.search(r'if \[ -z "\$PG_PASSWORD" \]; then(.*?)fi', step, flags=re.S)
        if not empty_branch or "exit 0" not in empty_branch.group(1) or "exit 1" in empty_branch.group(1):
            findings.append("210 fails when the optional PostgreSQL override is absent")
    if "CNA_POSTGRES_ADMIN_PASSWORD" in bootstrap:
        findings.append("000 still requires CNA_POSTGRES_ADMIN_PASSWORD, which the backend bootstrap never uses")
    return findings


def audit_identity_imports(imports_tf, teardown):
    findings = []
    code = _hcl_code(imports_tf)
    targets = re.findall(r"import\s*\{[^}]*?to\s*=\s*([A-Za-z0-9_.\[\]\"]+)", code, flags=re.S)
    if sorted(targets) != sorted(IMPORTED_IDENTITY):
        findings.append(f"import targets {sorted(targets)} != {sorted(IMPORTED_IDENTITY)}")
    for identifier in re.findall(r"\bid\s*=\s*(\"[^\"]*\")", code):
        if re.search(r"\d{12}", identifier):
            findings.append(f"import id hardcodes an account: {identifier}")
        if "${" not in identifier:
            findings.append(f"import id is a literal: {identifier}")
    for address in IMPORTED_IDENTITY:
        if address not in teardown:
            findings.append(f"330 does not keep {address} out of a destroy")
    return findings


class PreflightIsReadOnlyTests(unittest.TestCase):
    def test_the_real_preflight_is_read_only(self):
        self.assertEqual(audit_preflight(_read(PREFLIGHT)), [])

    def test_a_write_operation_in_the_allow_list_is_caught(self):
        text = _read(PREFLIGHT).replace('"acm describe-certificate"', '"s3api create-bucket"')
        self.assertTrue(any("create-bucket" in f for f in audit_preflight(text)))

    def test_a_direct_aws_write_is_caught(self):
        text = _read(PREFLIGHT) + '\n& aws iam create-role --role-name x\n'
        self.assertTrue(any("outside the read-only wrapper" in f for f in audit_preflight(text)))

    def test_a_github_write_is_caught(self):
        text = _read(PREFLIGHT) + '\n& gh secret set X --body y\n'
        findings = audit_preflight(text)
        self.assertTrue(any("GitHub write" in f for f in findings), findings)

    def test_a_file_write_is_caught(self):
        text = _read(PREFLIGHT) + '\n"x" | Set-Content report.json\n'
        self.assertTrue(any("Set-Content" in f for f in audit_preflight(text)))

    def test_a_redirection_to_a_file_is_caught(self):
        text = _read(PREFLIGHT) + '\n$report > preflight.json\n'
        self.assertTrue(any("redirection" in f for f in audit_preflight(text)))

    def test_a_wrapper_that_stops_refusing_methods_is_caught(self):
        text = _read(PREFLIGHT).replace('"-X", ', "")
        self.assertTrue(any('"-X"' in f for f in audit_preflight(text)))

    def test_a_preflight_that_cannot_fail_is_caught(self):
        text = re.sub(r"(?m)^\s*exit 1\s*$", "    exit 0", _read(PREFLIGHT))
        self.assertIn("never exits non-zero", audit_preflight(text))

    def test_terraform_pin_is_read_from_the_setup_action(self):
        self.assertIn(".github/actions/setup-terraform/action.yml", _read(PREFLIGHT))

    def test_printed_backend_names_match_the_initializer(self):
        """The preflight prints the other environment's lock table for the first
        bootstrap, so it must derive it exactly as the initializer does."""
        pattern = re.compile(r"(?m)^\s*\$repoHash\s*=\s*(.+)$")
        initializer = _read(ROOT / "scripts" / "Initialize-CnaAwsGitHubSecrets.ps1")
        self.assertEqual(pattern.findall(_read(PREFLIGHT)), pattern.findall(initializer))
        self.assertIn('"$ProjectName-$Environment-tfstate-$accountId-$RegionShort-$repoHash"', initializer)
        self.assertIn("-tfstate-", _read(PREFLIGHT))


class RuntimeSecretsAreGeneratedTests(unittest.TestCase):
    def test_each_workload_root_generates_its_runtime_secrets(self):
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root.relative_to(ROOT).as_posix()):
                self.assertEqual(audit_generated_secrets(_root_files(root)), [])

    def test_the_roots_generate_them_identically(self):
        dev, prod = (_read(root / "secrets.tf") for root in WORKLOAD_ROOTS)
        self.assertEqual(dev, prod)

    def test_a_required_variable_is_caught(self):
        files = _root_files(WORKLOAD_ROOTS[0])
        files["variables.tf"] = re.sub(
            r'(variable "nextauth_secret" \{.*?)default\s*=\s*""', r"\1", files["variables.tf"], count=1, flags=re.S
        )
        self.assertIn("variable nextauth_secret must default to empty (optional override)",
                      audit_generated_secrets(files))

    def test_a_raw_variable_passed_to_a_module_is_caught(self):
        files = _root_files(WORKLOAD_ROOTS[0])
        files["main.tf"] = files["main.tf"].replace("= local.db_admin_password", "= var.db_admin_password", 1)
        self.assertTrue(any("passes var.db_admin_password" in f for f in audit_generated_secrets(files)))

    def test_a_password_with_special_characters_is_caught(self):
        files = _root_files(WORKLOAD_ROOTS[0])
        files["secrets.tf"] = files["secrets.tf"].replace("special = false", "special = true", 1)
        self.assertTrue(any("alphanumeric" in f for f in audit_generated_secrets(files)))

    def test_a_keeper_is_caught(self):
        files = _root_files(WORKLOAD_ROOTS[0])
        files["secrets.tf"] = files["secrets.tf"].replace(
            'resource "random_bytes" "credential_encryption_key" {\n  length = 32',
            'resource "random_bytes" "credential_encryption_key" {\n  length = 32\n  keepers = { a = "b" }',
        )
        self.assertTrue(any("keepers" in f for f in audit_generated_secrets(files)))

    def test_a_short_key_is_caught(self):
        files = _root_files(WORKLOAD_ROOTS[0])
        files["secrets.tf"] = files["secrets.tf"].replace(
            'resource "random_bytes" "credential_encryption_key" {\n  length = 32',
            'resource "random_bytes" "credential_encryption_key" {\n  length = 16',
        )
        self.assertIn("random_bytes.credential_encryption_key must be 32 bytes", audit_generated_secrets(files))


class WorkflowSecretRequirementTests(unittest.TestCase):
    def setUp(self):
        self.prereqs = _read(WORKFLOWS / "100-validate-prereqs.yml")
        self.deploy = _read(WORKFLOWS / "210-deploy.yml")
        self.bootstrap = _read(WORKFLOWS / "000-bootstrap-backend.yml")

    def test_the_real_workflows(self):
        self.assertEqual(audit_workflow_secret_requirements(self.prereqs, self.deploy, self.bootstrap), [])

    def test_requiring_a_generated_secret_again_is_caught(self):
        prereqs = self.prereqs.replace(
            'check_secret "CNA_NEXTAUTH_SECRET"           "$V_CNA_NEXTAUTH_SECRET"           "override only (generated when unset)"',
            'check_secret "CNA_NEXTAUTH_SECRET"           "$V_CNA_NEXTAUTH_SECRET"',
        )
        self.assertIn("100 still requires the generated CNA_NEXTAUTH_SECRET",
                      audit_workflow_secret_requirements(prereqs, self.deploy, self.bootstrap))

    def test_dropping_an_externally_issued_secret_is_caught(self):
        prereqs = re.sub(r'(?m)^\s*check_secret "DOCKERHUB_TOKEN".*\n', "", self.prereqs)
        self.assertIn("100 no longer requires the externally issued DOCKERHUB_TOKEN",
                      audit_workflow_secret_requirements(prereqs, self.deploy, self.bootstrap))

    def test_a_deploy_that_fails_without_the_override_is_caught(self):
        deploy = self.deploy.replace(
            'Terraform generates the master password and stores it in Secrets Manager."\n            exit 0',
            'Terraform generates the master password and stores it in Secrets Manager."\n            exit 1',
        )
        self.assertIn("210 fails when the optional PostgreSQL override is absent",
                      audit_workflow_secret_requirements(self.prereqs, deploy, self.bootstrap))


class IdentityImportTests(unittest.TestCase):
    def setUp(self):
        self.teardown = _read(WORKFLOWS / "330-teardown.yml")

    def test_each_workload_root_adopts_the_bootstrap_identity(self):
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root.relative_to(ROOT).as_posix()):
                self.assertEqual(audit_identity_imports(_read(root / "imports.tf"), self.teardown), [])

    def test_the_roots_import_identically(self):
        dev, prod = (_read(root / "imports.tf") for root in WORKLOAD_ROOTS)
        self.assertEqual(dev, prod)

    def test_a_hardcoded_account_is_caught(self):
        text = _read(WORKLOAD_ROOTS[0] / "imports.tf").replace(
            "${data.aws_caller_identity.current.account_id}", "123456789012"
        )
        self.assertTrue(any("hardcodes an account" in f for f in audit_identity_imports(text, self.teardown)))

    def test_an_import_330_would_destroy_is_caught(self):
        text = _read(WORKLOAD_ROOTS[0] / "imports.tf")
        teardown = self.teardown.replace("module.identity.aws_iam_role.github_deploy", "module.identity.removed")
        self.assertTrue(any("330 does not keep" in f for f in audit_identity_imports(text, teardown)))


if __name__ == "__main__":
    result = unittest.main(verbosity=2, exit=False).result
    sys.exit(0 if result.wasSuccessful() else 1)
