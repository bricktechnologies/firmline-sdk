# SPDX-License-Identifier: Apache-2.0
"""examples/torizon: the configuration loads in the agent, and the composition is one Docker
Compose accepts, with the agent service a Torizon device needs (a stop grace period long enough
for the agent to end what it follows, a restart policy, the socket and the composition folder)."""

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from harness import AGENT_BINARY

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "torizon"
MIN_GRACE_S = 15


def seconds(value) -> float:
    """A Compose duration as `config --format json` writes it: nanoseconds, or "1m30s"."""
    if isinstance(value, (int, float)):
        return value / 1e9
    units = {"h": 3600, "m": 60, "s": 1, "ms": 0.001}
    parts = re.findall(r"(\d+(?:\.\d+)?)(ms|h|m|s)", str(value))
    if not parts or "".join(n + u for n, u in parts) != str(value):
        raise AssertionError(f"not a duration: {value!r}")
    return sum(float(n) * units[u] for n, u in parts)


class TorizonConfiguration(unittest.TestCase):
    def test_agent_conf_loads(self):
        text = (EXAMPLE / "agent.conf").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "data"
            conf = Path(tmp) / "agent.conf"
            # The data folder of the example is the device's: use a temporary one for the test.
            conf.write_text(text.replace("[platform]\n", f"[platform]\ndata_dir = {data}\n", 1))
            result = subprocess.run(
                [AGENT_BINARY, "status", "--config", str(conf)],
                capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
            )
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertFalse(json.loads(result.stdout)["registered"])

    def test_agent_conf_has_the_components_of_a_torizon_device(self):
        text = (EXAMPLE / "agent.conf").read_text(encoding="utf-8")
        for line in ("serial = file:/run/firmline/serial-number", "version = os-release:VERSION_ID", "install = none",
                     "install = docker-compose", "version = package:1.0.0", "main = true"):
            self.assertIn(line, text)


@unittest.skipUnless(shutil.which("docker") or os.environ.get("FIRMLINE_REQUIRE_DOCKER"),
                     "no docker client")
class TorizonComposition(unittest.TestCase):
    def config(self) -> dict:
        result = subprocess.run(
            ["docker", "compose", "-f", str(EXAMPLE / "docker-compose.yml"), "config",
             "--format", "json"],
            capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL,
        )
        self.assertEqual(0, result.returncode, result.stderr)
        return json.loads(result.stdout)

    def test_the_composition_passes_docker_compose_config(self):
        self.assertIn("firmline-agent", self.config()["services"])

    def test_the_agent_service_has_a_long_enough_stop_grace_period(self):
        agent = self.config()["services"]["firmline-agent"]
        self.assertGreaterEqual(seconds(agent["stop_grace_period"]), MIN_GRACE_S)

    def test_the_agent_service_waits_for_the_registration_and_restarts(self):
        agent = self.config()["services"]["firmline-agent"]
        self.assertEqual(["run", "--wait-registration"], agent["command"])
        self.assertEqual("unless-stopped", agent["restart"])

    def test_the_agent_service_has_the_mounts_of_a_torizon_device(self):
        config = self.config()
        agent = config["services"]["firmline-agent"]
        mounts = {v["target"]: v for v in agent["volumes"]}
        self.assertEqual("volume", mounts["/var/lib/firmline"]["type"])
        self.assertIn("firmline-data", config["volumes"])
        self.assertEqual("/var/run/docker.sock", mounts["/var/run/docker.sock"]["source"])
        compose = "/var/sota/storage/docker-compose"
        self.assertEqual(compose, mounts[compose]["source"])
        self.assertTrue(mounts["/host/os-release"]["read_only"])
        self.assertTrue(mounts["/etc/firmline"]["read_only"])
        serial = mounts["/run/firmline/serial-number"]
        self.assertEqual("/sys/firmware/devicetree/base/serial-number", serial["source"])
        self.assertTrue(serial["read_only"])


CONSENT = Path(__file__).resolve().parents[2] / "examples" / "debian-script" / "consent.sh"


class ConsentExample(unittest.TestCase):
    """examples/debian-script/consent.sh (T186): it writes the question for the device's user
    interface, reads its answer and turns it into the exit code of consent_command; with no
    answer it defers by itself for one day."""

    def ask(self, answer, wait_s=30, folder=""):
        """Runs the example as the agent does; writes `answer` (None: no answer) once the
        question is there. `folder` (under the temporary one) holds the two files. Returns the
        exit code, the output and the question."""
        with tempfile.TemporaryDirectory() as tmp:
            question = Path(tmp) / folder / "question"
            reply = Path(tmp) / folder / "answer"
            env = dict(os.environ, FIRMLINE_CONSENT_QUESTION=str(question),
                       FIRMLINE_CONSENT_ANSWER=str(reply), FIRMLINE_CONSENT_WAIT=str(wait_s))
            process = subprocess.Popen(
                ["sh", str(CONSENT), "app", "1.1.0", "8c1f2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b"],
                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, text=True,
            )
            asked = ""
            for _ in range(100):
                if question.exists() and question.read_text():
                    asked = question.read_text()
                    break
                time.sleep(0.05)
            if answer is not None:
                reply.write_text(answer + "\n")
            out, _ = process.communicate(timeout=30)
            return process.returncode, out, asked

    def test_the_folder_of_the_files_is_made_when_missing(self):
        """From the review: /run is empty after every boot, and the default folder of the example
        is /run/firmline."""
        code, _, asked = self.ask("install", folder="run/firmline")
        self.assertEqual(0, code)
        self.assertEqual("app 1.1.0 8c1f2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b\n", asked)

    def test_a_question_it_cannot_write_defers_one_day_at_once(self):
        """From the review: when the user interface cannot be asked, the seconds come first (an
        error message as first line would be failed consent_failed) and nobody waits."""
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "file"
            blocker.write_text("")
            env = dict(os.environ, FIRMLINE_CONSENT_QUESTION=str(blocker / "question"),
                       FIRMLINE_CONSENT_ANSWER=str(blocker / "answer"), FIRMLINE_CONSENT_WAIT="30")
            started = time.monotonic()
            result = subprocess.run(
                ["sh", str(CONSENT), "app", "1.1.0", "8c1f2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b"],
                env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, text=True, timeout=30,
            )
        self.assertEqual((3, "86400"), (result.returncode, result.stdout.splitlines()[0]))
        self.assertLess(time.monotonic() - started, 5)

    def test_install(self):
        code, _, asked = self.ask("install")
        self.assertEqual(0, code)
        self.assertEqual("app 1.1.0 8c1f2a3b-4c5d-4e6f-8a9b-0c1d2e3f4a5b\n", asked)

    def test_defer(self):
        code, out, _ = self.ask("defer 3600")
        self.assertEqual((3, "3600"), (code, out.splitlines()[0]))

    def test_decline(self):
        self.assertEqual(4, self.ask("decline")[0])

    def test_no_answer_defers_one_day(self):
        code, out, _ = self.ask(None, wait_s=1)
        self.assertEqual((3, "86400"), (code, out.splitlines()[0]))

    def test_an_answer_it_cannot_read_defers_one_day(self):
        code, out, _ = self.ask("maybe")
        self.assertEqual((3, "86400"), (code, out.splitlines()[0]))


if __name__ == "__main__":
    unittest.main()
