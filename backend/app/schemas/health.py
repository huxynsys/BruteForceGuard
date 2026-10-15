import datetime
from typing import Dict, Literal, Optional

from pydantic import BaseModel, Field

# Define Literal types for health status to ensure strong typing
HealthStatus = Literal["HEALTHY", "DEGRADED", "UNAVAILABLE", "UNKNOWN", "N/A"]

class SubsystemStatus(BaseModel):
    """Represents the health status of a single subsystem."""
    name: str = Field(..., description="Name of the subsystem (e.g., Database, Detection Engine)")
    status: HealthStatus = Field(..., description="Current health status: HEALTHY, DEGRADED, UNAVAILABLE, UNKNOWN, N/A")
    details: Optional[str] = Field(None, description="Optional human-readable details or error message")
    last_checked_at: Optional[datetime.datetime] = Field(None, description="Timestamp of the last health check")

class OperationalMetrics(BaseModel):
    """Represents various operational metrics for the system."""
    last_event_received: Optional[datetime.datetime] = Field(None, description="Timestamp of the last authentication event received")
    events_processed_total: int = Field(0, description="Total number of authentication events processed since last restart")
    events_per_second: float = Field(0.0, description="Average events processed per second over the last aggregation interval")
    alerts_generated_total: int = Field(0, description="Total number of alerts generated since last restart")
    processing_errors_total: int = Field(0, description="Total number of errors encountered during event processing/detection/enrichment")
    queue_depth: int = Field(0, description="Current depth of any internal processing queue (0 if not applicable)")

class SystemStatusResponse(BaseModel):
    """Comprehensive system status response."""
    overall_status: HealthStatus = Field(..., description="Overall health status of the entire system")
    subsystems: Dict[str, SubsystemStatus] = Field(..., description="Detailed status for each subsystem")
    metrics: OperationalMetrics = Field(..., description="Operational metrics of the system")
    last_updated_at: datetime.datetime = Field(..., description="Timestamp when this status response was generated")
