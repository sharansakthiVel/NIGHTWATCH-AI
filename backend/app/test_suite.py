"""Comprehensive unit & integration test suite for NIGHTWATCH AI backend."""

from pathlib import Path
import tempfile
import unittest

from app.correlation import correlate_incidents
from app.csv_loader import load_csv_file, parse_login_csv_bytes
from app.database import Database
from app.detection import (
    detect_brute_force,
    detect_geo_anomalies,
    detect_unusual_hours,
    run_all_detections,
)
from app.geo import city_distance_km, get_city_coordinates
from app.replay import ReplayManager


class TestBruteForceDetection(unittest.TestCase):
    def test_positive_five_failed_in_ten_minutes(self):
        logs = [
            {"user": "Ravi", "timestamp": f"2026-12-22T10:0{i*2}:00", "status": "failed", "ip_address": "192.0.2.1"}
            for i in range(5)
        ]
        alerts = detect_brute_force(logs)
        self.assertEqual(len(alerts), 1)
        alert = alerts[0]
        self.assertEqual(alert["user"], "Ravi")
        self.assertEqual(alert["type"], "Brute Force Attack")
        self.assertEqual(alert["rule_code"], "BRUTE_FORCE")
        self.assertEqual(len(alert["evidence"]), 5)
        self.assertIn("risk_score", alert)
        self.assertIn("score_breakdown", alert)
        self.assertIn("recommended_actions", alert)

    def test_boundary_exact_ten_minute_span(self):
        logs = [
            {"user": "Alice", "timestamp": "2026-12-22T10:00:00", "status": "failed"},
            {"user": "Alice", "timestamp": "2026-12-22T10:02:30", "status": "failed"},
            {"user": "Alice", "timestamp": "2026-12-22T10:05:00", "status": "failed"},
            {"user": "Alice", "timestamp": "2026-12-22T10:07:30", "status": "failed"},
            {"user": "Alice", "timestamp": "2026-12-22T10:10:00", "status": "failed"},
        ]
        self.assertEqual(len(detect_brute_force(logs)), 1)

    def test_negative_four_failed_attempts(self):
        logs = [
            {"user": "Meera", "timestamp": f"2026-12-22T10:0{i}:00", "status": "failed"}
            for i in range(4)
        ]
        self.assertEqual(detect_brute_force(logs), [])

    def test_negative_spread_beyond_ten_minutes(self):
        logs = [
            {"user": "Bob", "timestamp": "2026-12-22T10:00:00", "status": "failed"},
            {"user": "Bob", "timestamp": "2026-12-22T10:03:00", "status": "failed"},
            {"user": "Bob", "timestamp": "2026-12-22T10:06:00", "status": "failed"},
            {"user": "Bob", "timestamp": "2026-12-22T10:09:00", "status": "failed"},
            {"user": "Bob", "timestamp": "2026-12-22T10:10:01", "status": "failed"},
        ]
        self.assertEqual(detect_brute_force(logs), [])

    def test_negative_successful_logins_do_not_trigger(self):
        logs = [
            {"user": "Sam", "timestamp": f"2026-12-22T10:0{i}:00", "status": "success"}
            for i in range(6)
        ]
        self.assertEqual(detect_brute_force(logs), [])

    def test_no_duplicate_alerts_for_single_seven_attempt_burst(self):
        logs = [
            {"user": "Ravi", "timestamp": f"2026-12-22T10:0{i}:00", "status": "failed"}
            for i in range(7)
        ]
        alerts = detect_brute_force(logs)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(len(alerts[0]["evidence"]), 7)

    def test_two_separate_attacks_produce_two_alerts(self):
        morning = [
            {"user": "Ravi", "timestamp": f"2026-12-22T09:0{i}:00", "status": "failed"}
            for i in range(5)
        ]
        afternoon = [
            {"user": "Ravi", "timestamp": f"2026-12-22T14:0{i}:00", "status": "failed"}
            for i in range(5)
        ]
        alerts = detect_brute_force(morning + afternoon)
        self.assertEqual(len(alerts), 2)

    def test_duplicate_events_deduplicated(self):
        single = {"user": "Eve", "timestamp": "2026-12-22T10:00:00", "status": "failed", "ip_address": "1.2.3.4", "city": "Delhi"}
        self.assertEqual(detect_brute_force([single] * 6), [])


class TestGeoAnomalyDetection(unittest.TestCase):
    def test_haversine_sanity(self):
        dist = city_distance_km("Chennai", "London")
        self.assertIsNotNone(dist)
        self.assertGreater(dist, 8000)
        self.assertLess(dist, 8500)
        self.assertIsNone(get_city_coordinates("AtlantisCity"))

    def test_positive_distant_cities_within_one_hour(self):
        logs = [
            {"user": "Arjun", "timestamp": "2026-12-22T11:30:00", "status": "success", "city": "Chennai"},
            {"user": "Arjun", "timestamp": "2026-12-22T12:12:00", "status": "success", "city": "London"},
        ]
        alerts = detect_geo_anomalies(logs)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule_code"], "GEO_ANOMALY")
        self.assertGreater(alerts[0]["metadata"]["distance_km"], 3000)
        self.assertEqual(len(alerts[0]["evidence"]), 2)

    def test_negative_nearby_cities_under_threshold(self):
        logs = [
            {"user": "Karthik", "timestamp": "2026-12-22T09:00:00", "status": "success", "city": "Chennai"},
            {"user": "Karthik", "timestamp": "2026-12-22T09:30:00", "status": "success", "city": "Bengaluru"},
        ]
        self.assertEqual(detect_geo_anomalies(logs), [])

    def test_negative_beyond_one_hour_window(self):
        logs = [
            {"user": "Arjun", "timestamp": "2026-12-22T10:00:00", "status": "success", "city": "Chennai"},
            {"user": "Arjun", "timestamp": "2026-12-22T11:01:00", "status": "success", "city": "London"},
        ]
        self.assertEqual(detect_geo_anomalies(logs), [])

    def test_negative_failed_logins_ignored(self):
        logs = [
            {"user": "Arjun", "timestamp": "2026-12-22T10:00:00", "status": "success", "city": "Chennai"},
            {"user": "Arjun", "timestamp": "2026-12-22T10:20:00", "status": "failed", "city": "London"},
        ]
        self.assertEqual(detect_geo_anomalies(logs), [])

    def test_unknown_city_safely_ignored(self):
        logs = [
            {"user": "Suresh", "timestamp": "2026-12-22T10:00:00", "status": "success", "city": "Chennai"},
            {"user": "Suresh", "timestamp": "2026-12-22T10:15:00", "status": "success", "city": "AtlantisCity"},
        ]
        self.assertEqual(detect_geo_anomalies(logs), [])


class TestUnusualHoursDetection(unittest.TestCase):
    def test_positive_boundaries_inclusive(self):
        logs = [
            {"user": "U1", "timestamp": "2026-12-22T01:00:00", "status": "success", "city": "Pune"},
            {"user": "U2", "timestamp": "2026-12-22T02:35:12", "status": "success", "city": "Delhi"},
            {"user": "U3", "timestamp": "2026-12-22T04:00:00", "status": "success", "city": "Mumbai"},
        ]
        alerts = detect_unusual_hours(logs)
        self.assertEqual(len(alerts), 3)
        self.assertEqual({a["user"] for a in alerts}, {"U1", "U2", "U3"})

    def test_negative_outside_window_and_failed_logins(self):
        logs = [
            {"user": "U1", "timestamp": "2026-12-22T00:59:59", "status": "success"},
            {"user": "U2", "timestamp": "2026-12-22T04:00:01", "status": "success"},
            {"user": "U3", "timestamp": "2026-12-22T02:30:00", "status": "failed"},
            {"user": "U4", "timestamp": "2026-12-22T13:15:00", "status": "success"},
        ]
        self.assertEqual(detect_unusual_hours(logs), [])


class TestMalformedRecordsAndCSV(unittest.TestCase):
    def test_malformed_records_handled_safely(self):
        logs = [
            {"user": "", "timestamp": "2026-12-22T02:00:00", "status": "success"},
            {"user": "Ravi", "timestamp": "not-a-timestamp", "status": "failed"},
            {"user": "Ravi", "timestamp": "2026-12-22T02:10:00", "status": "unknown_status"},
            None,
            {"user": "Ravi", "timestamp": "2026-12-22T02:15:00", "status": "success", "city": "Chennai"},
        ]
        res = run_all_detections(logs)
        self.assertEqual(res["summary"]["skipped_invalid_events"], 4)
        self.assertEqual(res["summary"]["unusual_hours_alerts"], 1)

    def test_csv_empty_and_headers_only(self):
        with self.assertRaises(ValueError):
            parse_login_csv_bytes(b"")
        with self.assertRaises(ValueError):
            parse_login_csv_bytes(b"user,timestamp,status\n")
        with self.assertRaises(ValueError):
            parse_login_csv_bytes(b"name,when\nRavi,2026-12-22\n")

    def test_csv_oversized_rejected(self):
        with self.assertRaises(ValueError):
            parse_login_csv_bytes(b"user,timestamp,status\n" + b"a" * 200, max_size_bytes=50)

    def test_csv_partial_invalid_rows(self):
        raw = (
            "user,timestamp,status,city\n"
            "Ravi,2026-12-22T02:00:00,success,Chennai\n"
            "BadRow,invalid-ts,success,Delhi\n"
            ",2026-12-22T03:00:00,failed,Mumbai\n"
        ).encode("utf-8")
        parsed = parse_login_csv_bytes(raw)
        self.assertEqual(parsed["total_rows"], 3)
        self.assertEqual(parsed["valid_rows"], 1)
        self.assertEqual(parsed["rejected_rows"], 2)


class TestCorrelationDatabaseAndReplay(unittest.TestCase):
    def test_sample_dataset_pipeline_db_and_replay(self):
        sample_csv = Path(__file__).resolve().parent.parent / "data" / "sample_logins.csv"
        parsed = load_csv_file(sample_csv)
        self.assertGreater(parsed["valid_rows"], 50)
        self.assertEqual(parsed["rejected_rows"], 0)

        with tempfile.TemporaryDirectory() as tmpdir:
            db = Database(Path(tmpdir) / "test.db")
            ins = db.insert_events(parsed["events"])
            self.assertEqual(ins["inserted"], parsed["valid_rows"])
            # Duplicate re-insert should be ignored
            ins2 = db.insert_events(parsed["events"])
            self.assertEqual(ins2["inserted"], 0)
            self.assertEqual(ins2["duplicates"], parsed["valid_rows"])

            res = run_all_detections(db.get_events(order="asc"))
            self.assertGreaterEqual(res["summary"]["brute_force_alerts"], 2)
            self.assertGreaterEqual(res["summary"]["geo_anomaly_alerts"], 3)
            self.assertGreaterEqual(res["summary"]["unusual_hours_alerts"], 3)
            self.assertIn("AtlantisCity", res["summary"]["unknown_cities_ignored_for_geo"])

            db.save_alerts(res["alerts"], replace=True)
            incidents = correlate_incidents(res["alerts"], window_hours=24)
            db.save_incidents(incidents, replace=True)

            # Ravi must be correlated into a multi-vector incident
            ravi_incidents = [i for i in incidents if i["user"] == "Ravi"]
            self.assertTrue(any(len(i["rule_types"]) >= 3 for i in ravi_incidents))

            # Negative cases must NOT produce alerts
            alert_users_bf = {a["user"] for a in res["alerts"] if a["rule_code"] == "BRUTE_FORCE"}
            self.assertNotIn("Meera", alert_users_bf)  # 4 failed attempts only
            alert_users_geo = {a["user"] for a in res["alerts"] if a["rule_code"] == "GEO_ANOMALY"}
            self.assertNotIn("Karthik", alert_users_geo)  # Chennai -> Bengaluru (<3000km)
            self.assertNotIn("Suresh", alert_users_geo)  # Unknown city AtlantisCity
            alert_users_uh = {a["user"] for a in res["alerts"] if a["rule_code"] == "UNUSUAL_HOURS"}
            self.assertNotIn("Divya", alert_users_uh)  # Failed login at 02:30 AM

            # Analyst status update preserved across save_incidents re-run
            target = incidents[0]["incident_id"]
            db.update_incident_status(target, "investigating", "Checked with user")
            db.save_incidents(incidents, replace=True)
            reloaded = db.get_incident_by_id(target)
            self.assertEqual(reloaded["status"], "investigating")
            self.assertEqual(reloaded["analyst_note"], "Checked with user")

            # Live attack replay progression
            replay = ReplayManager(db)
            replay.reset()
            self.assertEqual(replay.get_state()["status"], "idle")
            replay.start(speed_ms=250)
            self.assertEqual(replay.get_state()["status"], "running")
            step_state = replay.step(steps=parsed["valid_rows"])
            self.assertEqual(step_state["status"], "completed")
            self.assertEqual(step_state["stats"]["processed_count"], parsed["valid_rows"])
            self.assertEqual(step_state["stats"]["alert_count"], len(res["alerts"]))
            replay.pause()
            replay.reset()
            self.assertEqual(replay.get_state()["current_index"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
