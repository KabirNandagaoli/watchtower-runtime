from typing import List, Optional
from .models import Boundary

def compile_task(task: str, tools: Optional[List[str]] = None) -> Boundary:
    """A deliberately simple, deterministic demo compiler."""
    text = task.lower()
    # The current ControlledRuntime never dispatches processes. Keep the
    # generated boundary honest until a separately tested sandbox exists.
    processes: list[str] = []
    return Boundary(
        filesystem={"writable": ["/workspace"], "readable": ["/workspace"]},
        processes=processes,
        network="deny-all",
        expiry="30 minutes",
    )
