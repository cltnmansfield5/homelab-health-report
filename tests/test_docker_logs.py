import datetime as dt
import struct
import unittest
from unittest.mock import patch

from homelab_health.docker import Docker
from tests.fixtures import CONTAINER


START = dt.datetime(2024, 1, 1, tzinfo=dt.timezone.utc)
END = START + dt.timedelta(days=1)
OLD = "2024-01-01T01:01:00.001234567Z a prior job\n"
RECENT = "2024-01-01T16:46:44Z newer output\n"
LATEST = "2024-01-01T16:46:44.000000001Z a later job\n"


def wire(text, tty=False):
    payload = text.encode()
    return payload if tty or not payload else struct.pack(">BxxxI", 1, len(payload)) + payload


class DockerLogHistoryTests(unittest.TestCase):
    def collect(self, replies, tty=False, limit=8 * 1024 * 1024):
        docker = Docker()
        docker.version = "1.55"
        def get(path, query, budget):
            self.assertEqual(path, f"/v1.55/containers/{CONTAINER}/logs")
            self.assertEqual((query["since"], query["until"]), (int(START.timestamp()), int(END.timestamp())))
            response = replies[query["tail"]]
            if isinstance(response, Exception):
                raise response
            raw = wire(response, tty)
            return raw[:budget], len(raw) > budget

        with patch.object(docker, "get", side_effect=get):
            return docker.logs(CONTAINER, START, END, tty, limit=limit)

    def test_successful_stale_history_recovers_a_newer_suffix_with_overlap(self):
        # The repeated equal entries are legitimate; the overlapping read adds no third copy.
        logs, meta = self.collect({20000: OLD, 100: RECENT + LATEST, 1000: OLD + RECENT * 2 + LATEST})
        self.assertEqual(logs, OLD + RECENT * 2 + LATEST)
        self.assertTrue(meta["log_history_gap_detected"])
        self.assertEqual(meta["observed_first_utc"], OLD.split()[0])
        self.assertEqual(meta["observed_last_utc"], LATEST.split()[0])
        self.assertEqual(meta["tail_check"]["recovered_records"], 3)

    def test_empty_history_recovers_short_tail_even_when_wider_tail_is_empty(self):
        logs, meta = self.collect({20000: "", 100: OLD, 1000: ""}, tty=True)
        self.assertEqual(logs, OLD)
        self.assertTrue(meta["log_history_gap_detected"])
        self.assertEqual(meta["observed_first_utc"], OLD.split()[0])

    def test_empty_and_matching_sources_do_not_claim_a_gap_or_complete_history(self):
        for logs, status in (("", "no_records"), (OLD, "matching_latest")):
            with self.subTest(status=status):
                result, meta = self.collect({20000: logs, 100: logs})
                self.assertEqual(result, logs)
                self.assertNotIn("log_history_gap_detected", meta)
                self.assertEqual(meta["tail_check"]["status"], status)

    def test_supplemental_read_failure_keeps_available_history(self):
        result, meta = self.collect({20000: OLD, 100: TimeoutError()})
        self.assertEqual(result, OLD)
        self.assertEqual(meta["tail_check"]["status"], "unavailable")
        result, meta = self.collect({20000: OLD, 100: RECENT, 1000: TimeoutError()})
        self.assertEqual(result, OLD + RECENT)
        self.assertTrue(meta["log_history_gap_detected"])

    def test_recovery_budget_preserves_primary_and_records_the_omission(self):
        result, meta = self.collect({20000: OLD * 2, 100: LATEST, 1000: LATEST}, limit=110)
        self.assertEqual(result, OLD * 2)
        self.assertTrue(meta["log_history_gap_detected"])
        self.assertTrue(meta["tail_check"]["recovery_output_limited"])
        self.assertEqual(meta["observed_last_utc"], OLD.split()[0])

    def test_capped_tty_probe_never_appends_a_partial_record(self):
        logs, meta = self.collect({20000: "", 100: OLD + LATEST + "x" * 120, 1000: OLD + LATEST + "x" * 120},
                                  tty=True, limit=120)
        self.assertEqual(logs, OLD)
        self.assertTrue(meta["log_history_gap_detected"])
        self.assertTrue(meta["tail_check"]["probe_clipped"])
