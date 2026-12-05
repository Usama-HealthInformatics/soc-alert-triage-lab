
import unittest
from datetime import datetime, timedelta

from src.analyze_logs import analyze_events


def make_event(event_id, username, source_ip, minutes):
    timestamp = (
        datetime(2026, 11, 24, 8, 0, 0)
        + timedelta(minutes=minutes)
    )

    return {
        "timestamp": timestamp.isoformat(),
        "event_id": event_id,
        "username": username,
        "source_ip": source_ip,
        "parsed_time": timestamp,
    }


class TestSOCAnalyzer(unittest.TestCase):

    def test_five_failed_logins_generate_high_alert(self):
        events = [
            make_event(4625, "Bob", "203.0.113.25", i)
            for i in range(5)
        ]

        alerts = analyze_events(events)
        self.assertTrue(any(a["severity"] == "HIGH" for a in alerts))

    def test_success_after_failures_generates_critical_alert(self):
        events = [
            make_event(4625, "Bob", "203.0.113.25", i)
            for i in range(5)
        ]
        events.append(make_event(4624, "Bob", "203.0.113.25", 5))

        alerts = analyze_events(events)
        self.assertTrue(any(a["severity"] == "CRITICAL" for a in alerts))

    def test_special_privileges_generate_medium_alert(self):
        events = [
            make_event(4672, "Admin", "198.51.100.40", 0)
        ]

        alerts = analyze_events(events)
        self.assertTrue(any(a["severity"] == "MEDIUM" for a in alerts))

    def test_four_failed_logins_do_not_trigger_threshold(self):
        events = [
            make_event(4625, "Bob", "203.0.113.25", i)
            for i in range(4)
        ]

        alerts = analyze_events(events)
        self.assertFalse(any(a["severity"] == "HIGH" for a in alerts))

    def test_failures_outside_ten_minute_window_do_not_trigger_high(self):
        events = [
            make_event(4625, "Bob", "203.0.113.25", i * 11)
            for i in range(5)
        ]

        alerts = analyze_events(events)
        self.assertFalse(any(a["severity"] == "HIGH" for a in alerts))


if __name__ == "__main__":
    unittest.main()

