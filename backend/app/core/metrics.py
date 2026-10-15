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
        with self._lock:
            # Calculate events_per_second dynamically
            current_time = time.monotonic()
            elapsed_time = current_time - self._metrics["_interval_start_time"]
            events_per_second = self._metrics["_events_processed_interval"] / elapsed_time if elapsed_time > 0 else 0.0

            # Create a copy to avoid external modification
            metrics_copy = self._metrics.copy()
            metrics_copy["events_per_second"] = round(events_per_second, 2)
            metrics_copy.pop("_events_processed_interval")
            metrics_copy.pop("_interval_start_time")
            return metrics_copy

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
