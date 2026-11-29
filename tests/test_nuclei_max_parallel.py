"""Nuclei must not run more than N processes at once per host.

On 2026-11-26 six nuclei processes (one per Celery process, 1.1-1.4 GB each)
ran in parallel on the 8 GB yads VM and the kernel OOM-killed them over and
over. Extra scans now wait for a slot (host-wide flock files).
"""
import threading
from pathlib import Path
import time
from unittest.mock import MagicMock

import pytest

from yads.modules import nuclei_scanner as ns
from yads.modules.nuclei_scanner import (NucleiScanner, NucleiSlotTimeout, nuclei_slot,
                                         NUCLEI_MAX_PARALLEL_DEFAULT)


def _scanner(value=None):
    db = MagicMock()
    db.get.return_value = MagicMock(value=value) if value is not None else None
    return NucleiScanner(db_session=db)


def test_default_is_small():
    assert 1 <= NUCLEI_MAX_PARALLEL_DEFAULT <= 3
    assert _scanner()._max_parallel() == NUCLEI_MAX_PARALLEL_DEFAULT
    assert NucleiScanner(db_session=None)._max_parallel() == NUCLEI_MAX_PARALLEL_DEFAULT


@pytest.mark.parametrize("value,expected", [("3", 3), (" 4 ", 4), ("0", NUCLEI_MAX_PARALLEL_DEFAULT),
                                            ("-1", NUCLEI_MAX_PARALLEL_DEFAULT),
                                            ("viele", NUCLEI_MAX_PARALLEL_DEFAULT), ("999", 32)])
def test_configured_value(value, expected):
    assert _scanner(value)._max_parallel() == expected


def test_slots_block_beyond_limit(tmp_path):
    with nuclei_slot(2, slot_dir=str(tmp_path)) as a, nuclei_slot(2, slot_dir=str(tmp_path)) as b:
        assert {a, b} == {0, 1}
        with pytest.raises(NucleiSlotTimeout):
            with nuclei_slot(2, slot_dir=str(tmp_path), wait_s=0.3, poll_s=0.05):
                pass
    with nuclei_slot(2, slot_dir=str(tmp_path), wait_s=0):     # freed again
        pass


def test_slot_freed_on_exception(tmp_path):
    with pytest.raises(RuntimeError):
        with nuclei_slot(1, slot_dir=str(tmp_path)):
            raise RuntimeError("scan crashed")
    with nuclei_slot(1, slot_dir=str(tmp_path), wait_s=0):
        pass


def test_waiter_gets_slot_when_freed(tmp_path):
    running, peak, lock = [0], [0], threading.Lock()

    def scan():
        with nuclei_slot(2, slot_dir=str(tmp_path), wait_s=10, poll_s=0.02):
            with lock:
                running[0] += 1
                peak[0] = max(peak[0], running[0])
            time.sleep(0.1)
            with lock:
                running[0] -= 1

    threads = [threading.Thread(target=scan) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert peak[0] == 2


def test_run_scan_uses_slot(tmp_path, monkeypatch):
    """run_scan must not start nuclei while all slots are taken."""
    monkeypatch.setattr(ns, "NUCLEI_SLOT_DIR", str(tmp_path))
    monkeypatch.setattr(ns, "NUCLEI_SLOT_WAIT_S", 0.2)
    monkeypatch.setattr(ns, "NUCLEI_SLOT_POLL_S", 0.05)
    monkeypatch.setattr(ns.shutil, "which", lambda _b: "/usr/bin/nuclei")
    popen = MagicMock()
    monkeypatch.setattr(ns.subprocess, "Popen", popen)
    sc = NucleiScanner(db_session=None)
    with nuclei_slot(NUCLEI_MAX_PARALLEL_DEFAULT, slot_dir=str(tmp_path)), \
         nuclei_slot(NUCLEI_MAX_PARALLEL_DEFAULT, slot_dir=str(tmp_path)):
        res = sc.run_scan("https://example.com")
    assert popen.call_count == 0
    assert "no free nuclei slot" in res["error"]


def test_wait_fits_inside_celery_time_limit():
    """Waiting + the 20 min nuclei timeout must stay under Celery's hard kill."""
    import re
    src = (Path(ns.__file__).parent.parent / "worker_core.py").read_text()   # no celery import needed
    limit = int(re.search(r"task_time_limit\s*=\s*(\d+)", src).group(1))
    assert ns.NUCLEI_SLOT_WAIT_S + 1200 < limit
