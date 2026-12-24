"""Runs collectors in threads of the test process, with a fake session."""

from __future__ import annotations

import asyncio
import threading
from pathlib import Path

from m365_incident_response_tools.case.store import CaseInfo, CaseStore
from m365_incident_response_tools.collector.process import collector_lock
from m365_incident_response_tools.collector.service import Collector
from tests.fake_graph import FakeSession


class CollectorThreads:
    """A launcher. Every collector it starts uses ``session``."""

    def __init__(self, session: FakeSession) -> None:
        self.session = session
        self.infos: list[CaseInfo] = []
        self.threads: list[threading.Thread] = []
        self.folders: list[Path] = []

    def __call__(self, folder: Path) -> None:
        """Start a collector for a case folder."""
        thread = threading.Thread(target=self._run, args=(folder,))
        self.threads.append(thread)
        self.folders.append(folder)
        thread.start()

    def _make_session(self, info: CaseInfo) -> FakeSession:
        self.infos.append(info)
        return self.session

    def _run(self, folder: Path) -> None:
        with collector_lock(folder), CaseStore.open(folder) as case:
            asyncio.run(Collector(case, self._make_session, poll_seconds=0.005).run())

    def stop(self) -> None:
        """Close every collector that still runs."""
        for thread, folder in zip(self.threads, self.folders, strict=True):
            if thread.is_alive():
                with CaseStore.open(folder) as case:
                    case.add_request("close", {})
            thread.join(30)
            assert not thread.is_alive()
