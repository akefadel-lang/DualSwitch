from __future__ import annotations

import threading

from dp_replay_window import ReplayWindow


def test_replay_window_basic():
    window = ReplayWindow(64)
    assert not window.commit_owned(1)
    assert window.commit_owned(1)
    assert not window.commit_owned(3)
    assert not window.commit_owned(2)
    assert not window.commit_owned(100)
    assert window.commit_owned(36)
    assert not window.commit_owned(37)


def test_replay_window_race():
    window = ReplayWindow(4096)
    results: list[bool] = []
    lock = threading.Lock()

    def worker() -> None:
        accepted = not window.commit(777)
        with lock:
            results.append(accepted)

    threads = [threading.Thread(target=worker) for _ in range(32)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(results) == 1
