"""
server/worker_pool.py  —  Dynamic Worker Pool Scheduler
========================================================
Spec requirement (SCSWP.txt §52-76):
  "Instead of permanently allocating threads to every client, the server
   maintains a shared pool of workers capable of executing authorized operations.
   The scheduler considers: client priority, operation priority, waiting time,
   congestion level, server load, worker availability, file-lock state,
   resource consumption, resource debt."

Architecture:
  ┌──────────────────────────────────┐
  │         Priority Queue           │
  │  (score = priority / wait_debt)  │
  └──────────────────┬───────────────┘
                     ↓
          ┌──────────────────────┐
          │   Worker Pool (N=8)  │
          │  READ WRITE SYNC …   │
          └──────────────────────┘

Thread-debt fairness: clients that have consumed many resources get
lower priority, while long-waiting clients get increasing priority.
"""

import asyncio
import heapq
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Coroutine


MAX_WORKERS      = 8    # Concurrent operations across all clients
DEBT_DECAY_RATE  = 0.9  # Per-second resource-debt decay


@dataclass(order=True)
class WorkItem:
    """Priority queue entry — lower score = higher priority."""
    score:       float
    enqueued_at: float = field(compare=False)
    item_id:     str   = field(compare=False)
    session_id:  str   = field(compare=False)
    op_type:     str   = field(compare=False)   # READ | WRITE | APPEND | SYNC
    coro_fn:     Any   = field(compare=False)   # async callable → result
    future:      Any   = field(compare=False)   # asyncio.Future for caller


class WorkerPool:
    """
    Shared async worker pool with priority scheduling and resource-debt fairness.
    """

    def __init__(self, max_workers: int = MAX_WORKERS):
        self._max_workers   = max_workers
        self._active        = 0
        self._queue: list   = []   # min-heap of WorkItem
        self._client_debt: dict[str, float] = {}
        self._loop: asyncio.AbstractEventLoop = None
        self._running = False

    def _get_score(self, session_id: str, op_type: str, wait_time: float) -> float:
        """
        Lower score = executed sooner.
        Score = resource_debt - (wait_boost)
        READ operations get slight priority over WRITE (lower score).
        """
        debt      = self._client_debt.get(session_id, 0.0)
        op_weight = {"READ": 0, "WRITE": 10, "APPEND": 8, "SYNC": 5}.get(op_type, 5)
        wait_boost = min(wait_time * 2, 50)   # Waiting clients get priority boost
        return debt + op_weight - wait_boost

    async def submit(
        self,
        session_id: str,
        op_type: str,
        coro_fn: Callable[[], Coroutine],
    ) -> Any:
        """
        Submit an operation to the scheduler.
        Returns the result when execution completes.
        Awaitable — blocks caller until the operation executes.
        """
        loop = asyncio.get_running_loop()
        fut  = loop.create_future()
        now  = time.monotonic()
        score = self._get_score(session_id, op_type, 0)

        item = WorkItem(
            score=score,
            enqueued_at=now,
            item_id=str(uuid.uuid4()),
            session_id=session_id,
            op_type=op_type,
            coro_fn=coro_fn,
            future=fut,
        )
        heapq.heappush(self._queue, item)
        self._try_dispatch()
        return await fut

    def _try_dispatch(self):
        """Dispatch as many queued items as worker slots allow."""
        while self._queue and self._active < self._max_workers:
            # Re-score top item with current wait time
            item = heapq.heappop(self._queue)
            wait = time.monotonic() - item.enqueued_at
            item.score = self._get_score(item.session_id, item.op_type, wait)

            self._active += 1
            asyncio.ensure_future(self._execute(item))

    async def _execute(self, item: WorkItem):
        try:
            result = await item.coro_fn()
            if not item.future.done():
                item.future.set_result(result)
            # Accumulate resource debt for this client
            self._client_debt[item.session_id] = (
                self._client_debt.get(item.session_id, 0.0) + 5.0
            )
        except Exception as exc:
            if not item.future.done():
                item.future.set_exception(exc)
        finally:
            self._active -= 1
            # Decay all client debts
            for sid in list(self._client_debt):
                self._client_debt[sid] *= DEBT_DECAY_RATE
                if self._client_debt[sid] < 0.1:
                    del self._client_debt[sid]
            self._try_dispatch()

    @property
    def active_workers(self) -> int:
        return self._active

    @property
    def queue_depth(self) -> int:
        return len(self._queue)

    def get_stats(self) -> dict:
        return {
            "active_workers": self._active,
            "max_workers":    self._max_workers,
            "queue_depth":    len(self._queue),
            "client_debts":   {k: round(v, 1) for k, v in self._client_debt.items()},
        }


# Global singleton
worker_pool = WorkerPool(max_workers=8)
