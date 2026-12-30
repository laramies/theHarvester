from __future__ import annotations

import asyncio
import contextlib
import logging
import os
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from pydantic import ValidationError

from .run_models import RunRequest
from .run_store import RunStore
from .run_worker import RunWorkerService  # noqa: TC001 - runtime type-hint resolution requires this import
from .schedule_models import DispatchState, ScheduleDispatchResponse, ScheduleResponse, parse_utc, utc_iso, utc_now_datetime
from .schedule_store import ScheduleStore

if TYPE_CHECKING:
    from datetime import datetime

ScheduleStoreFactory = Callable[[], ScheduleStore]
RunStoreFactory = Callable[[], RunStore]
EnabledCheck = Callable[[], bool]
_LOGGER = logging.getLogger(__name__)
SCHEDULER_RETRY_SECONDS = 1.0
SCHEDULER_MAX_RETRY_SECONDS = 60.0


def _log_task_failure(task: asyncio.Task[None]) -> None:
    """Report a crashed scheduler as soon as the task finishes."""
    if task.cancelled():
        return
    error = task.exception()
    if error is not None:
        _LOGGER.error(
            '%s exited unexpectedly',
            task.get_name(),
            exc_info=(type(error), error, error.__traceback__),
        )


def _enabled_from_environment() -> bool:
    return os.getenv('THEHARVESTER_SCHEDULER', 'enabled').casefold() != 'disabled'


class ScheduleDispatcher:
    """Reserve one scheduled occurrence and submit its ordinary run records."""

    def __init__(
        self,
        schedule_store: ScheduleStore | None = None,
        run_store: RunStore | None = None,
        *,
        worker: RunWorkerService,
    ) -> None:
        self.schedule_store = schedule_store or ScheduleStore()
        self.run_store = run_store or RunStore()
        self.worker = worker

    async def refresh(self, schedule_id: str) -> None:
        await self._reconcile_pending(schedule_id)

    async def dispatch_now(self, schedule_id: str) -> ScheduleDispatchResponse | None:
        schedule = await self.schedule_store.get(schedule_id)
        if schedule is None:
            return None
        schedule.valid_template()
        if not self.worker.enabled or not self.worker.available:
            raise RuntimeError('theHarvester execution worker is unavailable')
        return await self._enqueue_targets(schedule, scheduled_for=utc_now_datetime(), raise_on_all_invalid=True)

    async def dispatch_claimed(self, schedule: ScheduleResponse, owner_id: str) -> None:
        if not await self.schedule_store.renew_claim(schedule.schedule_id, owner_id):
            raise RuntimeError('Scheduler lost its occurrence claim before dispatching scheduled runs')
        if schedule.validation_error is not None:
            _LOGGER.warning('Pausing schedule %s because its stored template is no longer valid', schedule.schedule_id)
            await self.schedule_store.pause_invalid_claim(
                schedule.schedule_id,
                owner_id,
                error=f'Schedule paused because it is no longer valid: {schedule.validation_error}',
            )
            return
        _run, timing = schedule.valid_template()
        if schedule.next_run_at is None:
            await self.schedule_store.complete_claim(
                schedule.schedule_id,
                owner_id,
                scheduled_for=utc_now_datetime(),
                next_run_at=None,
                error='Claimed schedule did not have a next run time',
            )
            return
        scheduled_for = parse_utc(schedule.next_run_at)

        if not self.worker.enabled or not self.worker.available:
            await self.schedule_store.defer_claim(
                schedule.schedule_id,
                owner_id,
                seconds=60,
                error='Execution worker is unavailable; occurrence deferred',
            )
            return

        active = await self._reconcile_pending(
            schedule.schedule_id,
            current_occurrence=scheduled_for,
            reserved_only=schedule.overlap_policy == 'queue',
            claim_owner=owner_id,
        )
        if schedule.overlap_policy == 'skip' and active:
            next_run = timing.next_future_after(scheduled_for)
            await self.schedule_store.complete_claim(
                schedule.schedule_id,
                owner_id,
                scheduled_for=scheduled_for,
                next_run_at=next_run,
                error='Occurrence skipped because a prior scheduled batch is still active',
            )
            return

        dispatch = await self._enqueue_targets(schedule, scheduled_for=scheduled_for, claim_owner=owner_id)
        next_run = timing.next_future_after(scheduled_for)
        errors = list(dispatch.errors)
        if not dispatch.run_ids and dispatch.skipped_targets:
            errors.append('Every target was already reserved for this occurrence')
        await self.schedule_store.complete_claim(
            schedule.schedule_id,
            owner_id,
            scheduled_for=scheduled_for,
            next_run_at=next_run,
            error='; '.join(errors) if errors else None,
        )

    async def _reconcile_pending(
        self,
        schedule_id: str,
        *,
        current_occurrence: datetime | None = None,
        reserved_only: bool = False,
        claim_owner: str | None = None,
    ) -> bool:
        active = False
        dispatches = await self.schedule_store.pending_dispatches(schedule_id, reserved_only=reserved_only)
        for index, dispatch in enumerate(dispatches, start=1):
            if index % 100 == 0:
                if claim_owner is not None and not await self.schedule_store.renew_claim(schedule_id, claim_owner):
                    raise RuntimeError('Scheduler lost its occurrence claim while reconciling scheduled runs')
                await asyncio.sleep(0)
            run = await self.run_store.get(dispatch.run_id)
            if run is None:
                if dispatch.state == 'reserved':
                    if current_occurrence is None:
                        active = True
                    elif parse_utc(dispatch.scheduled_for) != current_occurrence:
                        await self.schedule_store.set_dispatch_state(
                            dispatch.run_id,
                            'failed',
                            'Reserved occurrence was superseded before run creation',
                        )
                    continue
                await self.schedule_store.set_dispatch_state(
                    dispatch.run_id,
                    'failed',
                    'Scheduled run record is missing',
                )
                continue
            status = str(run['status'])
            if status in {'queued', 'running', 'cancelling'}:
                if current_occurrence is None or parse_utc(dispatch.scheduled_for) != current_occurrence:
                    active = True
                state: DispatchState = 'queued' if status == 'queued' else 'running' if status == 'running' else 'cancelling'
                if dispatch.state != state:
                    await self.schedule_store.set_dispatch_state(dispatch.run_id, state)
            elif status == 'completed':
                await self.schedule_store.set_dispatch_state(dispatch.run_id, 'completed')
            elif status == 'cancelled':
                await self.schedule_store.set_dispatch_state(dispatch.run_id, 'cancelled', run.get('error'))
            else:
                await self.schedule_store.set_dispatch_state(dispatch.run_id, 'failed', run.get('error'))
        return active

    async def _enqueue_targets(
        self,
        schedule: ScheduleResponse,
        *,
        scheduled_for: datetime,
        claim_owner: str | None = None,
        raise_on_all_invalid: bool = False,
    ) -> ScheduleDispatchResponse:
        run_ids: list[str] = []
        skipped_targets: list[str] = []
        errors: list[str] = []
        validation_failure_count = 0
        first_validation_error: ValidationError | None = None
        attempted_count = 0
        run_template, _timing = schedule.valid_template()
        template: dict[str, Any] = run_template.model_dump()
        dispatches = await self.schedule_store.reserve_dispatches(
            schedule.schedule_id,
            scheduled_for,
            {target: str(uuid4()) for target in schedule.targets},
        )

        for index, dispatch in enumerate(dispatches, start=1):
            target = dispatch.target
            if dispatch.state != 'reserved':
                if claim_owner is not None and await self.run_store.get(dispatch.run_id) is not None:
                    run_ids.append(dispatch.run_id)
                else:
                    skipped_targets.append(target)
            else:
                run_id = dispatch.run_id
                existing = await self.run_store.get(run_id)
                failed = False
                if existing is None:
                    attempted_count += 1
                    run_request = None
                    try:
                        run_request = RunRequest.model_validate({**template, 'target': target})
                        await self.run_store.create(run_request, run_id=run_id)
                    except Exception as error:
                        existing = await self.run_store.get(run_id)
                        if existing is None:
                            if isinstance(error, ValidationError):
                                validation_failure_count += 1
                                if raise_on_all_invalid and first_validation_error is None:
                                    first_validation_error = error
                            detail = (
                                'Stored run template is no longer valid'
                                if run_request is None or isinstance(error, ValidationError)
                                else f'{type(error).__name__}: {error}'
                            )
                            message = f'{target}: {detail}'
                            await self.schedule_store.set_dispatch_state(run_id, 'failed', message)
                            errors.append(message)
                            failed = True
                if not failed:
                    await self.schedule_store.set_dispatch_state(run_id, 'queued')
                    run_ids.append(run_id)
            if index % 100 == 0:
                if claim_owner is not None and not await self.schedule_store.renew_claim(
                    schedule.schedule_id,
                    claim_owner,
                ):
                    raise RuntimeError('Scheduler lost its occurrence claim while enqueueing targets')
                await asyncio.sleep(0)

        if (
            first_validation_error is not None
            and not run_ids
            and not skipped_targets
            and validation_failure_count == attempted_count
        ):
            raise first_validation_error
        if run_ids:
            self.worker.wake()
        return ScheduleDispatchResponse(
            schedule_id=schedule.schedule_id,
            scheduled_for=utc_iso(scheduled_for),
            run_ids=run_ids,
            skipped_targets=skipped_targets,
            errors=errors,
        )


@dataclass(slots=True)
class _SchedulerSession:
    """Loop-bound state for one started scheduler instance."""

    store: ScheduleStore
    owner_id: str
    stop_event: asyncio.Event
    wakeup_event: asyncio.Event
    task: asyncio.Task[None] | None = None


class SchedulerService:
    """Own scheduler lifecycle state and its explicit worker dependency."""

    def __init__(
        self,
        worker: RunWorkerService,
        *,
        schedule_store_factory: ScheduleStoreFactory = ScheduleStore,
        run_store_factory: RunStoreFactory = RunStore,
        enabled_check: EnabledCheck = _enabled_from_environment,
    ) -> None:
        self.worker = worker
        self._schedule_store_factory = schedule_store_factory
        self._run_store_factory = run_store_factory
        self._enabled_check = enabled_check
        self._session: _SchedulerSession | None = None

    @property
    def enabled(self) -> bool:
        return self._enabled_check()

    @property
    def available(self) -> bool:
        session = self._session
        return session is not None and session.task is not None and not session.task.done()

    def wake(self) -> None:
        session = self._session
        if session is not None:
            session.wakeup_event.set()

    def dispatcher(
        self,
        schedule_store: ScheduleStore | None = None,
        run_store: RunStore | None = None,
    ) -> ScheduleDispatcher:
        return ScheduleDispatcher(schedule_store, run_store, worker=self.worker)

    async def start(self) -> None:
        if not self.enabled:
            return
        if self.available:
            return
        if self._session is not None:
            await self.stop()

        session = _SchedulerSession(
            store=self._schedule_store_factory(),
            owner_id=str(uuid4()),
            stop_event=asyncio.Event(),
            wakeup_event=asyncio.Event(),
        )
        self._session = session
        session.task = asyncio.create_task(
            self._scheduler_loop(session),
            name=f'theharvester-scheduler-{session.owner_id}',
        )
        session.task.add_done_callback(_log_task_failure)

    async def stop(self) -> None:
        session = self._session
        if session is None:
            return
        task = session.task
        try:
            session.stop_event.set()
            session.wakeup_event.set()
            if task is not None:
                try:
                    await asyncio.shield(task)
                except asyncio.CancelledError:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                    raise
        finally:
            try:
                await session.store.release_claims(session.owner_id)
            finally:
                if self._session is session:
                    self._session = None

    async def _wait_for_work(self, session: _SchedulerSession) -> None:
        session.wakeup_event.clear()
        next_due = await session.store.next_due_at()
        if next_due is None:
            timeout = 5.0
        else:
            timeout = max(0.5, min(5.0, (next_due - utc_now_datetime()).total_seconds()))
        try:
            await asyncio.wait_for(session.wakeup_event.wait(), timeout=timeout)
        except TimeoutError:
            pass

    async def _scheduler_iteration(self, session: _SchedulerSession, dispatcher: ScheduleDispatcher) -> None:
        claimed = await session.store.claim_due(session.owner_id, limit=1)
        if not claimed:
            await self._wait_for_work(session)
            return
        for schedule in claimed:
            if session.stop_event.is_set():
                break
            try:
                await dispatcher.dispatch_claimed(schedule, session.owner_id)
            except Exception as error:
                _LOGGER.warning(
                    'Deferring schedule %s after a dispatch failure: %s',
                    schedule.schedule_id,
                    type(error).__name__,
                )
                await session.store.defer_claim(
                    schedule.schedule_id,
                    session.owner_id,
                    seconds=60,
                    error=f'{type(error).__name__}: {error}',
                )

    async def _scheduler_loop(self, session: _SchedulerSession) -> None:
        dispatcher = self.dispatcher(session.store, self._run_store_factory())
        await session.store.initialize()
        consecutive_failures = 0
        while not session.stop_event.is_set():
            try:
                await self._scheduler_iteration(session, dispatcher)
            except Exception:
                # One failed claim, dispatch bookkeeping, or store read must not stop every other schedule.
                consecutive_failures += 1
                delay = min(SCHEDULER_MAX_RETRY_SECONDS, SCHEDULER_RETRY_SECONDS * 2 ** min(consecutive_failures - 1, 8))
                _LOGGER.exception('Scheduler iteration failed; retrying in %.1f seconds', delay)
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(session.stop_event.wait(), timeout=delay)
            else:
                consecutive_failures = 0
