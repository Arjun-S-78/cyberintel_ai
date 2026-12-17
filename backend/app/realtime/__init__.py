"""Real-time watchlist monitoring and SSE event streaming package."""
from app.realtime.hub import AlertEventHub, LiveEvent, alert_hub
from app.realtime.watcher import ensure_default_watchlists, evaluate_watchlists, run_realtime_sync_cycle

__all__ = [
    "AlertEventHub",
    "LiveEvent",
    "alert_hub",
    "ensure_default_watchlists",
    "evaluate_watchlists",
    "run_realtime_sync_cycle",
]
