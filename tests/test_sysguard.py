"""Safety, reliability, and performance regression tests for SysGuard AI."""

from __future__ import annotations

import os
import socket
import time
from pathlib import Path

import actions
from health_score import calculate_health_score
from malware_analysis import calculate_entropy, hash_file, identify_file
from metrics_store import MetricsStore


def test_clean_temp_files_only_removes_old_files(tmp_path: Path):
    fresh_file = tmp_path / "fresh.txt"
    fresh_file.write_text("active session")

    old_file = tmp_path / "old.txt"
    old_file.write_text("stale cache")
    old_mtime = time.time() - (30 * 3600)
    os.utime(old_file, (old_mtime, old_mtime))

    hidden_old = tmp_path / ".X11-unix"
    hidden_old.write_text("keep")
    os.utime(hidden_old, (old_mtime, old_mtime))

    link_old = tmp_path / "symlink_old"
    link_old.symlink_to(fresh_file)

    ok, msg = actions.clean_temp_files(tmp_dir=str(tmp_path), max_age_hours=24.0)
    assert ok is True
    assert not old_file.exists(), "Old file (>24h) should have been cleaned"
    assert fresh_file.exists(), "Fresh file (<24h) MUST be preserved"
    assert hidden_old.exists(), "Hidden system files MUST be preserved"
    assert link_old.is_symlink(), "Symlinks MUST never be followed or removed blindly"
    assert "1 old item" in msg


def test_clean_temp_files_keeps_old_folder_with_new_file_or_socket(tmp_path: Path):
    old = time.time() - 72 * 3600

    def make(name, new_file=False, sock=False):
        folder = tmp_path / name
        (folder / "src").mkdir(parents=True)
        (folder / "src" / "a.txt").write_text("x")
        if sock:
            s = socket.socket(socket.AF_UNIX)
            cwd = os.getcwd()
            os.chdir(folder / "src")  # socket paths have a length limit
            try:
                s.bind("s")
            finally:
                os.chdir(cwd)
            s.close()
        for p in [*folder.rglob("*"), folder]:
            os.utime(p, (old, old))
        if new_file:
            os.utime(folder / "src" / "a.txt")
        return folder

    all_old, working, running = make("all_old"), make("working", new_file=True), make("running", sock=True)
    actions.clean_temp_files(tmp_dir=str(tmp_path))
    assert not all_old.exists()
    assert (working / "src" / "a.txt").exists(), "a file saved now must stay, even in an old folder"
    assert running.exists(), "a folder with a program's socket must stay"


def test_dashboard_is_for_this_computer_only():
    config = (Path(__file__).resolve().parents[1] / ".streamlit" / "config.toml").read_text()
    assert 'address = "localhost"' in config


def test_kill_process_blocks_critical_and_self_pids():
    for dangerous in (0, 1, -5, os.getpid(), os.getppid()):
        ok, msg = actions.kill_process(dangerous)
        assert ok is False
        assert "Refused" in msg

    ok, msg = actions.kill_process("not-a-pid")  # type: ignore[arg-type]
    assert ok is False
    assert "Invalid PID" in msg


def test_metrics_store_wal_and_whitelist(tmp_path: Path):
    db = tmp_path / "test_metrics.db"
    store = MetricsStore(db_path=db)
    # Invalid column name must be rejected safely without SQL injection
    res = store.get_trend("cpu_percent; DROP TABLE metrics_summary; --")
    assert res == {"timestamps": [], "values": []}

    snap = {
        "cpu": {"percent": 22.5},
        "ram": {"percent": 60.0, "used_gb": 4.6, "swap_percent": 10.0},
        "disk": [{"mountpoint": "/", "percent": 45.0, "used_gb": 120.0}],
        "processes": {"total_count": 150, "total_zombie": 0},
    }
    store.save_snapshot(snap, health_score=88)
    trend = store.get_trend("cpu_percent", hours=24)
    assert trend["values"] == [22.5]


def test_malware_analysis_hash_entropy_and_identify(tmp_path: Path):
    sample = tmp_path / "disguised.jpg"
    sample.write_bytes(b"#!/bin/sh\necho hello\n")
    info = identify_file(str(sample))
    assert info["exists"] is True
    assert info["claimed_ext"] == ".jpg"
    hashes = hash_file(str(sample))
    assert len(hashes["sha256"]) == 64
    ent = calculate_entropy(str(sample))
    assert 0.0 <= ent["entropy"] <= 8.0


def test_health_score_basic():
    snap = {
        "cpu": {"percent": 15.0},
        "ram": {"percent": 50.0, "swap_percent": 5.0},
        "disk": [{"mountpoint": "/", "percent": 40.0, "used_gb": 80.0}],
        "processes": {"total_count": 120, "total_zombie": 0},
    }
    sec = {"firewall": {"status": "active"}, "open_ports": [], "updates": {"count": 0}}
    result = calculate_health_score(snap, sec)
    assert isinstance(result, dict)
    assert "score" in result and 0 <= result["score"] <= 100
