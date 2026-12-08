
"""Unit and integration tests for the threaded encryption worker.

Owner: Mariam Ibrahim.
Contract: docs/interface_contract.md, section 4.6.

Run from the backend directory:
    python -m pytest tests/test_encryption_worker.py -v

Tests cover:
- Background thread execution
- Single and multiple encryption jobs
- Fresh keys and nonces through the simulated hybrid pipeline
- Job identification and result correctness
- Invalid job handling
- Recovery after encryption failures
- Exception traceback cleanup
- Original job dictionary preservation
- Queue completion
- Graceful shutdown
- Multiple concurrent workers
- Conditional real hybrid encryption integration

Until the real hybrid encryption pipeline is implemented, most tests
replace encrypt_message() with a stand-in using the real AES module.
"""

from __future__ import annotations

import queue
import threading

import pytest

from app.crypto import (
    aes_module,
    hashing_module,
    hybrid_crypto,
    rsa_module,
)

from app.crypto.encryption_worker import EncryptionWorker


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

TIMEOUT = 5
INTEGRATION_TIMEOUT = 30

# Check whether the required integration functions exist.
# This checks availability, not whether their implementations are complete.
REAL_PIPELINE_READY = all(
    hasattr(module, name)
    for module, name in [
        (hybrid_crypto, "encrypt_message"),
        (rsa_module, "generate_rsa_keypair"),
        (hashing_module, "sha256_hex"),
    ]
)


# ---------------------------------------------------------------------------
# Mock hybrid encryption pipeline
# ---------------------------------------------------------------------------

def _fake_encrypt_message(**kwargs):
    """Simulate hybrid encryption using the real AES-256-GCM module.

    A fresh AES key and nonce are generated for each message.

    The AES key is returned only for verification during testing.
    Real encrypted messages must never expose plaintext session keys.
    """

    if kwargs.get("plaintext") == "boom":
        raise ValueError("simulated failure")

    key = aes_module.generate_aes_key()

    nonce, ciphertext, tag = aes_module.aes_encrypt(
        key,
        kwargs["plaintext"].encode("utf-8"),
    )

    return {
        "key": key,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "tag": tag,
        "sender": kwargs["sender"],
        "thread": threading.current_thread().name,
    }


@pytest.fixture
def fake_pipeline(monkeypatch):
    """Temporarily replace the real hybrid encryption function."""

    monkeypatch.setattr(
        hybrid_crypto,
        "encrypt_message",
        _fake_encrypt_message,
        raising=False,
    )


# ---------------------------------------------------------------------------
# Shared worker fixture
# ---------------------------------------------------------------------------

@pytest.fixture
def worker_queues(fake_pipeline):
    """Start a worker and guarantee shutdown after each test."""

    jobs = queue.Queue()
    results = queue.Queue()

    worker = EncryptionWorker(jobs, results)
    worker.start()

    try:
        yield worker, jobs, results

    finally:
        jobs.put(None)
        worker.join(TIMEOUT)

        assert not worker.is_alive(), "Worker failed to shut down"


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _job(job_id, plaintext="hello"):
    """Create a sample encryption job."""

    return {
        "job_id": job_id,
        "plaintext": plaintext,
        "sender": "alice",
        "recipient": "bob",
        "sender_private_key_pem": b"-",
        "recipient_public_key_pem": b"-",
    }


def _decrypt_mock_result(outcome):
    """Decrypt a simulated hybrid encryption result."""

    return aes_module.aes_decrypt(
        outcome["key"],
        outcome["nonce"],
        outcome["ciphertext"],
        outcome["tag"],
    )


# ---------------------------------------------------------------------------
# Worker initialization and background execution
# ---------------------------------------------------------------------------

def test_worker_is_a_daemon_thread():
    """Verify that EncryptionWorker is configured as a daemon thread."""

    worker = EncryptionWorker(
        queue.Queue(),
        queue.Queue(),
    )

    assert isinstance(worker, threading.Thread)
    assert worker.daemon is True


def test_encryption_runs_in_background_thread(worker_queues):
    """Verify that encryption runs outside the main thread."""

    worker, jobs, results = worker_queues

    jobs.put(_job("thread-test"))

    job_id, outcome = results.get(timeout=TIMEOUT)

    assert job_id == "thread-test"
    assert isinstance(outcome, dict)

    assert outcome["thread"] == worker.name
    assert outcome["thread"] != threading.current_thread().name


# ---------------------------------------------------------------------------
# Encryption job functionality
# ---------------------------------------------------------------------------

def test_single_job(worker_queues):
    """Verify that one encryption job is processed successfully."""

    _, jobs, results = worker_queues

    jobs.put(_job("job-1", "secret text"))

    job_id, outcome = results.get(timeout=TIMEOUT)

    assert job_id == "job-1"
    assert isinstance(outcome, dict)

    assert _decrypt_mock_result(outcome) == b"secret text"


def test_every_message_gets_fresh_key_and_nonce(worker_queues):
    """Verify separate encryption calls through the simulated pipeline.

    This checks the simulated pipeline, not the real hybrid implementation.
    """

    _, jobs, results = worker_queues

    for i in range(20):
        jobs.put(_job(i, "same text"))

    outcomes = [
        results.get(timeout=TIMEOUT)[1]
        for _ in range(20)
    ]

    assert all(isinstance(outcome, dict) for outcome in outcomes)

    assert len({
        outcome["key"]
        for outcome in outcomes
    }) == 20

    assert len({
        outcome["nonce"]
        for outcome in outcomes
    }) == 20

    assert all(
        _decrypt_mock_result(outcome) == b"same text"
        for outcome in outcomes
    )


def test_results_keep_job_ids(worker_queues):
    """Verify that results retain their original job identifiers."""

    _, jobs, results = worker_queues

    for i in range(10):
        jobs.put(_job(i, f"msg {i}"))

    outcomes = [
        results.get(timeout=TIMEOUT)
        for _ in range(10)
    ]

    ids = sorted(
        job_id for job_id, _ in outcomes
    )

    assert ids == list(range(10))

    for job_id, outcome in outcomes:
        assert isinstance(outcome, dict)

        assert _decrypt_mock_result(
            outcome
        ) == f"msg {job_id}".encode("utf-8")


# ---------------------------------------------------------------------------
# Error handling and recovery
# ---------------------------------------------------------------------------

def test_failed_job_does_not_stop_worker(worker_queues):
    """Verify that one failed job does not terminate the worker."""

    worker, jobs, results = worker_queues

    jobs.put(_job("bad", "boom"))
    jobs.put(_job("good", "fine"))

    bad_id, bad = results.get(timeout=TIMEOUT)
    good_id, good = results.get(timeout=TIMEOUT)

    assert bad_id == "bad"
    assert isinstance(bad, ValueError)

    assert good_id == "good"
    assert isinstance(good, dict)

    assert _decrypt_mock_result(good) == b"fine"

    assert worker.is_alive()


def test_non_dict_job_reports_type_error(worker_queues):
    """Verify that invalid job types are rejected."""

    _, jobs, results = worker_queues

    jobs.put("not a dict")

    job_id, outcome = results.get(timeout=TIMEOUT)

    assert job_id is None
    assert isinstance(outcome, TypeError)


def test_missing_arguments_reported(worker_queues):
    """Verify that incomplete jobs return an exception."""

    _, jobs, results = worker_queues

    jobs.put({
        "job_id": 7,
    })

    job_id, outcome = results.get(timeout=TIMEOUT)

    assert job_id == 7
    assert isinstance(outcome, Exception)


def test_exception_traceback_removed(worker_queues):
    """Verify removal of exception tracebacks and chained exceptions."""

    _, jobs, results = worker_queues

    jobs.put(_job("failed", "boom"))

    job_id, outcome = results.get(timeout=TIMEOUT)

    assert job_id == "failed"
    assert isinstance(outcome, ValueError)

    assert outcome.__traceback__ is None
    assert outcome.__cause__ is None
    assert outcome.__context__ is None


# ---------------------------------------------------------------------------
# Job data protection
# ---------------------------------------------------------------------------

def test_job_dict_not_modified(worker_queues):
    """Verify that the worker does not modify the original job."""

    _, jobs, results = worker_queues

    job = _job("original-job", "private message")
    original = job.copy()

    jobs.put(job)

    job_id, outcome = results.get(timeout=TIMEOUT)

    assert job_id == "original-job"
    assert isinstance(outcome, dict)

    assert job == original


# ---------------------------------------------------------------------------
# Queue completion and graceful shutdown
# ---------------------------------------------------------------------------

def test_none_stops_worker(fake_pipeline):
    """Verify that the None sentinel stops the worker."""

    jobs = queue.Queue()
    results = queue.Queue()

    worker = EncryptionWorker(jobs, results)
    worker.start()

    jobs.put(None)

    worker.join(TIMEOUT)

    assert not worker.is_alive()
    assert results.empty()
    assert jobs.unfinished_tasks == 0


def test_queue_join_works(worker_queues):
    """Verify that every processed job is marked as completed."""

    _, jobs, results = worker_queues

    for i in range(5):
        jobs.put(_job(i))

    done = threading.Event()

    def wait_for_queue():
        jobs.join()
        done.set()

    waiter = threading.Thread(
        target=wait_for_queue,
        daemon=True,
    )

    waiter.start()

    assert done.wait(TIMEOUT), "Queue join did not complete"

    waiter.join(TIMEOUT)

    assert jobs.unfinished_tasks == 0

    outcomes = [
        results.get(timeout=TIMEOUT)
        for _ in range(5)
    ]

    assert all(
        isinstance(outcome, dict)
        for _, outcome in outcomes
    )


def test_pending_jobs_finish_before_shutdown(fake_pipeline):
    """Verify that queued jobs finish before the worker shuts down."""

    jobs = queue.Queue()
    results = queue.Queue()

    worker = EncryptionWorker(jobs, results)
    worker.start()

    try:
        for i in range(10):
            jobs.put(_job(i, f"pending {i}"))

    finally:
        jobs.put(None)
        worker.join(TIMEOUT)

    assert not worker.is_alive()

    outcomes = [
        results.get(timeout=TIMEOUT)
        for _ in range(10)
    ]

    assert sorted(
        job_id for job_id, _ in outcomes
    ) == list(range(10))

    for job_id, outcome in outcomes:
        assert isinstance(outcome, dict)

        assert _decrypt_mock_result(
            outcome
        ) == f"pending {job_id}".encode("utf-8")

    assert jobs.unfinished_tasks == 0


# ---------------------------------------------------------------------------
# Multiple concurrent workers
# ---------------------------------------------------------------------------

def test_several_workers_share_one_queue(fake_pipeline):
    """Verify that multiple workers safely process a shared job queue."""

    jobs = queue.Queue()
    results = queue.Queue()

    workers = [
        EncryptionWorker(jobs, results)
        for _ in range(4)
    ]

    for worker in workers:
        worker.start()

    try:
        # Submit 200 encryption jobs.
        for i in range(200):
            jobs.put(_job(i, f"msg {i}"))

        # Retrieve all results.
        outcomes = [
            results.get(timeout=TIMEOUT)
            for _ in range(200)
        ]

        # Verify that no jobs were lost or duplicated.
        assert sorted(
            job_id for job_id, _ in outcomes
        ) == list(range(200))

        # Verify that every job succeeded.
        assert all(
            isinstance(outcome, dict)
            for _, outcome in outcomes
        )

        # Verify fresh nonces in the simulated pipeline.
        assert len({
            outcome["nonce"]
            for _, outcome in outcomes
        }) == 200

        # Verify fresh keys in the simulated pipeline.
        assert len({
            outcome["key"]
            for _, outcome in outcomes
        }) == 200

        # Verify that every result matches its original job.
        for job_id, outcome in outcomes:

            decrypted = _decrypt_mock_result(outcome)

            assert decrypted == f"msg {job_id}".encode("utf-8")

    finally:
        for _ in workers:
            jobs.put(None)
        for worker in workers:
            worker.join(TIMEOUT)

    assert all(not worker.is_alive() for worker in workers)
    assert jobs.unfinished_tasks == 0


# ---------------------------------------------------------------------------
# Real hybrid encryption integration
# ---------------------------------------------------------------------------

@pytest.mark.skipif(
    not REAL_PIPELINE_READY,
    reason=(
        "Required hybrid encryption, RSA or hashing "
        "functions are not available yet"
    ),
)
def test_with_real_hybrid_pipeline():
    """Verify that the worker integrates with the real hybrid pipeline.

    This test runs when the required functions are available.
    Function availability does not guarantee implementation readiness.
    """

    from app.schemas import EncryptedMessage

    private_key, public_key = rsa_module.generate_rsa_keypair()

    jobs = queue.Queue()
    results = queue.Queue()

    worker = EncryptionWorker(jobs, results)
    worker.start()

    try:
        jobs.put({
            "job_id": 1,
            "plaintext": "hi bob",
            "sender": "alice",
            "recipient": "bob",
            "sender_private_key_pem": private_key,
            "recipient_public_key_pem": public_key,
        })

        job_id, outcome = results.get(
            timeout=INTEGRATION_TIMEOUT
        )

        assert job_id == 1

        assert not isinstance(outcome, Exception), (
            f"Hybrid encryption failed: {type(outcome).__name__}"
        )

        assert isinstance(outcome, EncryptedMessage)

    finally:
        jobs.put(None)
        worker.join(TIMEOUT)

        assert not worker.is_alive()
