# SPDX-License-Identifier: Apache-2.0
"""firmline-agent run, consent_command (T186, D84 of the platform): after the download is verified
and before installing, the customer's program answers with its exit code: 0 installs, 3 defers
for the seconds on its first output line (`deferred` with `until`), 4 declines (`declined`);
anything else is `failed consent_failed`, and past consent_timeout `failed consent_timeout`."""

import datetime
import os
import shutil
import time
import unittest
from pathlib import Path

from harness import utc_now, wait_until
from test_ota import SCRIPTS, OtaBase, payload, process_gone


class ConsentTest(OtaBase):
    # -- helpers

    def consent(self, *answers):
        """A copy of the test consent command in a folder of its own, with its answers (one per
        call, the last repeated); returns the folder."""
        folder = self.tmp / "consent"
        folder.mkdir(parents=True)
        shutil.copy(SCRIPTS / "consent.sh", folder / "consent.sh")
        os.chmod(folder / "consent.sh", 0o755)
        (folder / "answers").write_text("".join(a + "\n" for a in answers))
        return folder

    def start(self, *answers, **settings):
        """An agent with component `app` (install-ok.sh, version 1.0.0) and the consent command;
        returns the agent, its device, the component folder and the consent folder."""
        consent = self.consent(*answers)
        app, folder = self.component("app")
        settings.setdefault("consent_command", str(consent / "consent.sh"))
        agent, device = self.start_agent({"app": app}, **settings)
        return agent, device, folder, consent

    def calls(self, consent):
        path = consent / "calls"
        return path.read_text().splitlines() if path.exists() else []

    # -- tests

    def test_exit_0_installs_and_the_command_gets_component_version_release(self):
        agent, device, folder, consent = self.start("0")

        offer = self.offer(device, "app", "1.1.0", payload(2000))
        result = self.platform.wait_results(device)[0]

        self.assertEqual({"release": offer.release, "result": "installed", "fw": "1.1.0"}, result)
        self.assertEqual([f"app 1.1.0 {offer.release}"], self.calls(consent))
        log = agent.running_log
        self.assertLess(log.index("downloaded and verified"), log.index("consent: answered 0"))
        self.assertLess(log.index("consent: answered 0"), log.index("script: installing version"))
        self.assert_clean(agent)
        self.finish(agent)

    def test_exit_3_sends_deferred_with_until_and_installs_nothing(self):
        agent, device, folder, consent = self.start("3 120")

        before = utc_now().replace(microsecond=0)
        offer = self.offer(device, "app", "1.1.0", payload(2000))
        result = self.platform.wait_results(device)[0]
        after = utc_now()

        self.assertEqual(
            {"release", "result", "until", "detail"}, set(result), "no fw in a deferral"
        )
        self.assertEqual(
            (offer.release, "deferred", "user_deferred"),
            (result["release"], result["result"], result["detail"]),
        )
        self.assertRegex(result["until"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        until = datetime.datetime.strptime(result["until"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc
        )
        delay = datetime.timedelta(seconds=120)
        self.assertGreaterEqual(until, before + delay)
        self.assertLessEqual(until, after + delay)
        self.assertFalse((folder / "runs").exists(), "the install script never ran")
        self.assert_clean(agent)
        self.finish(agent)

    def test_a_new_offer_after_a_deferral_asks_again(self):
        """RF 1: the platform offers again after `until`, or when it did not take the deferral
        (a wrong device clock): the command is asked again, never the old deferral resent."""
        agent, device, folder, consent = self.start("3 3600", "0")
        offer = self.offer(device, "app", "1.1.0", payload(2000))
        self.assertEqual("deferred", self.platform.wait_results(device)[0]["result"])

        self.repeat(offer)
        second = self.platform.wait_results(device, count=2)[1]

        self.assertEqual({"release": offer.release, "result": "installed", "fw": "1.1.0"}, second)
        self.assertEqual(2, len(self.calls(consent)))
        stored = agent.read_json(f"result-{offer.release}.json")["payload"]
        self.assertIn('"result":"installed"', stored)
        self.assert_clean(agent)
        self.finish(agent)

    def test_exit_4_sends_declined_and_a_new_offer_gets_it_again(self):
        agent, device, folder, consent = self.start("4")
        offer = self.offer(device, "app", "1.1.0", payload(2000))
        result = self.platform.wait_results(device)[0]

        self.assertEqual(
            {"release": offer.release, "result": "declined", "detail": "user_declined"}, result
        )
        again = self.repeat(offer)
        self.platform.wait_results(device, count=2)
        messages = self.result_messages(device)
        self.assertEqual(messages[0].payload, messages[1].payload, "the stored refusal again")
        self.assertEqual(1, len(self.calls(consent)), "not asked again")
        self.assertEqual([], self.ranges(again), "no second download")
        self.assertFalse((folder / "runs").exists())
        self.assert_clean(agent)
        self.finish(agent)

    def test_unknown_exit_code_sends_consent_failed(self):
        agent, device, folder, consent = self.start("7")
        offer = self.offer(device, "app", "1.1.0", payload(2000))
        result = self.platform.wait_results(device)[0]

        self.assertEqual(
            {"release": offer.release, "result": "failed", "fw": "1.0.0", "detail": "consent_failed"},
            result,
        )
        self.assertFalse((folder / "runs").exists())
        self.assert_clean(agent)
        self.finish(agent)

    def test_a_command_that_does_not_exist_sends_consent_failed(self):
        agent, device, folder, consent = self.start("0", consent_command="/nonexistent/ask-user")
        offer = self.offer(device, "app", "1.1.0", payload(2000))
        result = self.platform.wait_results(device)[0]

        self.assertEqual(
            {"release": offer.release, "result": "failed", "fw": "1.0.0", "detail": "consent_failed"},
            result,
        )
        self.assertFalse((folder / "runs").exists())
        self.assert_clean(agent)
        self.finish(agent)

    def test_bad_deferral_seconds_send_consent_failed(self):
        """RF 4: never a deferral the platform would discard (beyond 30 days, not a number)."""
        values = ["2592001", "0", "-5", "10 s", ""]
        agent, device, folder, consent = self.start(*(f"3 {v}" for v in values))
        for i, value in enumerate(values):
            with self.subTest(value=value):
                offer = self.offer(device, "app", f"1.{i + 1}.0", payload(2000, seed=i))
                result = self.platform.wait_results(device, count=i + 1)[i]
                self.assertEqual(
                    {
                        "release": offer.release,
                        "result": "failed",
                        "fw": "1.0.0",
                        "detail": "consent_failed",
                    },
                    result,
                )
        self.assertEqual(len(values), len(self.calls(consent)))
        self.assertFalse((folder / "runs").exists())
        self.finish(agent)

    def test_consent_timeout_kills_the_command_and_sends_consent_timeout(self):
        """RF 3: a command that ignores SIGTERM is killed with its group at the limit."""
        agent, device, folder, consent = self.start("ignore-term", consent_timeout=10)
        offer = self.offer(device, "app", "1.1.0", payload(2000))
        wait_until(lambda: (consent / "sleep.pid").exists(), 30, "the command")
        started = time.monotonic()
        result = self.platform.wait_results(device)[0]

        self.assertEqual(
            {"release": offer.release, "result": "failed", "fw": "1.0.0", "detail": "consent_timeout"},
            result,
        )
        self.assertLess(time.monotonic() - started, 25)
        sleeper = int((consent / "sleep.pid").read_text())
        wait_until(lambda: process_gone(sleeper), 5, "the command's process group killed")
        self.assertFalse((folder / "runs").exists())
        self.assert_clean(agent)
        self.finish(agent)

    def test_stop_while_the_command_runs_asks_again_at_the_next_start(self):
        """RF 2: no result while the user has not answered; the next start asks again, with the
        file already downloaded."""
        agent, device, folder, consent = self.start("sleep", "0")
        offer = self.offer(device, "app", "1.1.0", payload(2000))
        agent.wait_for_log("consent: asking the user")
        self.assertEqual(0, agent.stop())
        sleeper = int((consent / "sleep.pid").read_text())
        wait_until(lambda: process_gone(sleeper), 10, "the command ended with the agent")
        self.assertEqual([], self.platform.results(device))

        self.run_agent(agent)
        result = self.platform.wait_results(device)[0]

        self.assertEqual({"release": offer.release, "result": "installed", "fw": "1.1.0"}, result)
        self.assertEqual(2, len(self.calls(consent)))
        self.assertEqual(1, len(self.platform.download_requests(offer.url)), "one download")
        self.assert_clean(agent)
        self.finish(agent)

    def test_a_deferral_not_yet_acknowledged_is_sent_after_a_restart(self):
        agent, device, folder, consent = self.start("wait 3 120")
        offer = self.offer(device, "app", "1.1.0", payload(2000))
        wait_until(lambda: (consent / "waiting").exists(), 30, "the command waiting")
        self.broker.stop()
        (consent / "go").write_text("")
        agent.wait_for_log(f"release {offer.release}: result deferred")
        self.assertEqual(0, agent.stop())

        self.broker.start()
        self.mqtt.close()  # a new platform client: its subscription ended with the broker
        self.mqtt = self.platform.connect(self.broker)
        self.addCleanup(self.mqtt.close)
        self.run_agent(agent)
        result = self.platform.wait_results(device)[0]
        time.sleep(2)

        self.assertEqual(("deferred", 1), (result["result"], len(self.platform.results(device))))
        self.assertEqual(1, len(self.calls(consent)), "not asked again")
        self.finish(agent)

    def test_without_consent_command_nothing_is_asked(self):
        consent = self.consent("4")
        app, folder = self.component("app")
        agent, device = self.start_agent({"app": app})
        offer = self.offer(device, "app", "1.1.0", payload(2000))
        result = self.platform.wait_results(device)[0]

        self.assertEqual({"release": offer.release, "result": "installed", "fw": "1.1.0"}, result)
        self.assertEqual([], self.calls(consent))
        self.assertNotIn("consent:", agent.running_log)
        self.finish(agent)


if __name__ == "__main__":
    unittest.main()
