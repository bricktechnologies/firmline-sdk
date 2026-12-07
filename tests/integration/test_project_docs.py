# SPDX-License-Identifier: Apache-2.0
"""SECURITY.md and README.md tell where a vulnerability is reported and which builds are the
official ones: a public SDK must say both before anyone integrates it."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
REPO = "https://github.com/bricktechnologies/firmline-sdk"
IMAGE = "ghcr.io/bricktechnologies/firmline-agent"


def read(name: str) -> str:
    path = ROOT / name
    if not path.is_file():
        raise AssertionError(f"{name} is missing")
    return path.read_text(encoding="utf-8")


class SecurityPolicy(unittest.TestCase):
    def test_reports_go_to_private_vulnerability_reporting(self):
        text = read("SECURITY.md")
        self.assertIn(f"{REPO}/security/advisories/new", text)
        self.assertRegex(text, r"(?i)do not open a public issue")

    def test_supported_versions_are_stated(self):
        self.assertRegex(read("SECURITY.md"), r"(?im)^## Supported versions$")

    def test_no_promise_of_response_times(self):
        # A deadline would be a commitment of Brkt, not of the document.
        self.assertNotRegex(read("SECURITY.md"), r"(?i)\b(within|entro)\s+\d+\s*(hours?|days?)\b")


class OfficialSources(unittest.TestCase):
    def test_readme_names_the_official_sources(self):
        text = read("README.md")
        section = re.search(r"(?ms)^## Official sources and support$(.*?)(?=^## |\Z)", text)
        self.assertIsNotNone(section, "README.md has no '## Official sources and support'")
        body = section.group(1)
        self.assertIn(REPO, body)
        self.assertIn(IMAGE, body)
        self.assertIn("SECURITY.md", body)
        self.assertRegex(body, r"(?i)trademark")


class TorizonGuide(unittest.TestCase):
    def section(self) -> str:
        text = read("docs/integration.md")
        found = re.search(r"(?ms)^## Torizon$(.*?)(?=^## |\Z)", text)
        self.assertIsNotNone(found, "docs/integration.md has no '## Torizon'")
        return found.group(1)

    def test_the_section_names_what_a_torizon_engineer_needs(self):
        body = self.section()
        for word in ("pack", "apply", "--wait-registration", "docker exec", "stop_grace_period",
                     "health_timeout", "/var/run/docker.sock", "Torizon Cloud", "health_check_failed",
                     "install_failed", ".env"):
            self.assertIn(word, body)

    def test_the_section_says_why_the_serial_is_a_file_and_that_the_first_package_removes_no_image(self):
        body = self.section()
        self.assertIn("/sys/firmware", body)
        self.assertIn("--serial", body)
        self.assertRegex(body, r"(?i)first package[^.]*removes? no")

    def test_the_guide_has_a_trial_check_list_for_a_toradex_module(self):
        self.assertRegex(read("docs/integration.md"),
                         r"(?m)^## Check list for a trial on a Toradex module")

    def test_the_data_folder_lists_the_files_of_apply(self):
        text = read("docs/integration.md")
        data = re.search(r"(?ms)^## Data folder$(.*?)(?=^## )", text).group(1)
        for name in ("apply.json", "package.json", "compose-previous.yml", "apply.tmp/",
                     "apply-loaded.txt"):
            self.assertIn(f"| `{name}` |", data)

    def test_the_guide_no_longer_says_docker_support_is_planned(self):
        text = read("docs/integration.md")
        self.assertNotRegex(text, r"(?i)planned and not part of this release")
        self.assertNotIn("does not install such a component yet", text)

    def test_the_readme_says_torizon_is_supported_and_how_the_check_runs_docker(self):
        text = read("README.md")
        self.assertRegex(text, r"(?i)Torizon")
        self.assertNotRegex(text, r"(?i)planned \(T179\)")
        self.assertIn("--privileged", text)
        self.assertIn("firmline-docker", text)
        self.assertRegex(text, r"(?i)trial on a real Toradex module pending")
        self.assertNotRegex(text, r"(?i)ready: Toradex")


class ConsentGuide(unittest.TestCase):
    """T186: the guide says how consent_command answers, and the examples show the key."""

    def section(self) -> str:
        text = read("docs/integration.md")
        found = re.search(r"(?ms)^### Asking the user before installing.*?$(.*?)(?=^##+ |\Z)", text)
        self.assertIsNotNone(found, "docs/integration.md has no '### Asking the user before installing'")
        return found.group(1)

    def test_the_section_names_the_contract_of_the_command(self):
        body = self.section()
        for word in ("consent_command", "consent_timeout", "consent_failed", "user_deferred",
                     "user_declined", "deferred", "declined", "until", "2592000", "first line",
                     "| `0` |", "| `3` |", "| `4` |", "consent:"):
            self.assertIn(word, body)
        self.assertRegex(body, r"(?i)nobody answers")
        # From the review: standard output and standard error share the pipe, so the first line
        # may be a diagnostic unless the seconds are written and flushed first.
        self.assertIn("standard error", body)
        self.assertRegex(body, r"(?i)flush")

    def test_the_longest_deferral_suggested_is_29_days(self):
        # T193: a deferral of the full 30 days is discarded by the platform when the device clock
        # is ahead of its own, and the user is asked again; 29 days leave a day of margin.
        body = self.section()
        self.assertIn("29 days", body)
        self.assertIn("2505600", body)
        self.assertIn("29 days", read("examples/debian-script/consent.sh"))

    def test_the_results_and_the_torizon_section_name_it(self):
        text = read("docs/integration.md")
        results = re.search(r"(?ms)^### Results$(.*?)(?=^##+ )", text).group(1)
        for word in ("deferred", "declined", "consent_failed", "consent_timeout"):
            self.assertIn(word, results)
        torizon = re.search(r"(?ms)^## Torizon$(.*?)(?=^## )", text).group(1)
        self.assertIn("consent_command", torizon)

    def test_the_examples_show_the_key(self):
        for name in ("examples/debian-script/agent.conf", "examples/torizon/agent.conf"):
            text = read(name)
            self.assertIn("# consent_command = ", text, name)
            self.assertIn("# consent_timeout = 3600", text, name)

    def test_no_promise_of_compliance(self):
        self.assertNotRegex(self.section(), r"(?i)\b(guarantee|complies|compliant)\b")


if __name__ == "__main__":
    unittest.main()
