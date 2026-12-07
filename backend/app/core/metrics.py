import datetime
import threading
import time
from typing import Dict, Any

class SystemMetrics:
    """In-memory store for operational metrics, designed for concurrency."""

    def __init__(self):
        self._lock = threading.Lock()
        self._metrics: Dict[str, Any] = {
            "last_event_received": None, # datetime.datetime
            "events_processed_total": 0,
            "alerts_generated_total": 0,
            "processing_errors_total": 0,
            "_events_processed_interval": 0, # For EPS calculation
            "_interval_start_time": time.monotonic(), # For EPS calculation
        }

    def get_all_metrics(self) -> Dict[str, Any]:
        """Snapshot the counters, closing the EPS aggregation window.

        ``events_per_second`` measures the interval since the previous read
        (the reporting cadence of ``GET /health/status``), so it reflects
        recent throughput instead of an average diluted by uptime.  The
        cumulative totals are never reset.
        """
        with self._lock:
            current_time = time.monotonic()
            elapsed_time = current_time - self._metrics["_interval_start_time"]
            interval_events = self._metrics["_events_processed_interval"]
            events_per_second = interval_events / elapsed_time if elapsed_time > 0 else 0.0

            # Close the window: the next read measures the next interval.
            self._metrics["_events_processed_interval"] = 0
            self._metrics["_interval_start_time"] = current_time

            # Create a copy to avoid external modification
            metrics_copy = self._metrics.copy()
            metrics_copy["events_per_second"] = round(events_per_second, 2)
            metrics_copy.pop("_events_processed_interval")
            metrics_copy.pop("_interval_start_time")
            return metrics_copy

    def totals(self) -> Dict[str, Any]:
        """Read the cumulative counters WITHOUT closing the events/s window.

        ``get_all_metrics`` resets the EPS interval on every call, so a scraper
        using it would corrupt the System Status page. Prometheus derives its
        own rates from the totals.
        """
        with self._lock:
            return {
                "events_processed_total": self._metrics["events_processed_total"],
                "alerts_generated_total": self._metrics["alerts_generated_total"],
                "processing_errors_total": self._metrics["processing_errors_total"],
                "last_event_received": self._metrics["last_event_received"],
            }

    def last_event_received_at(self) -> datetime.datetime | None:
        """Timestamp of the last ingested event (``None`` since startup)."""
        with self._lock:
            return self._metrics["last_event_received"]

    def seconds_since_last_event(self) -> float | None:
        """Seconds since the last event, or ``None`` when none was received."""
        with self._lock:
            last = self._metrics["last_event_received"]
        if last is None:
            return None
        return (datetime.datetime.now(datetime.timezone.utc) - last).total_seconds()

    def increment_events_processed(self):
        with self._lock:
            self._metrics["events_processed_total"] += 1
            self._metrics["_events_processed_interval"] += 1
            self._metrics["last_event_received"] = datetime.datetime.now(datetime.timezone.utc)

    def increment_alerts_generated(self):
        with self._lock:
            self._metrics["alerts_generated_total"] += 1

    def increment_processing_errors(self):
        with self._lock:
            self._metrics["processing_errors_total"] += 1

    def reset_interval_metrics(self):
        """Resets interval-specific metrics, typically called periodically."""
        with self._lock:
            self._metrics["_events_processed_interval"] = 0
            self._metrics["_interval_start_time"] = time.monotonic()

# Global instance to be imported by services
system_metrics = SystemMetrics()
