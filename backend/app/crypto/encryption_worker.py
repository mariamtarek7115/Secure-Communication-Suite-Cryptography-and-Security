
"""Threaded encryption worker (queue-based), based on the project skeleton.

Owner: Mariam Ibrahim.
Contract: docs/interface_contract.md, section 4.6.

Overview
--------
Allows the application to submit encryption jobs to a thread-safe queue.
One or more background worker threads process the jobs through the hybrid
encryption pipeline and return results through a second queue.

Improvements over the original skeleton
---------------------------------------
- The original skeleton used AES-128-EAX and reused one cipher object.
- This implementation uses the AES-256-GCM hybrid encryption pipeline.
- A fresh session key, nonce and cipher instance are created for each
  message by hybrid_crypto.encrypt_message().
- The worker does not maintain a persistent AES key or cipher object.
- Failed encryption jobs do not terminate the worker.
- Sensitive exception tracebacks are removed before returning errors.
- Completed job references are released to reduce unnecessary retention
  of plaintext and private key material.

Job format
----------
{
    "job_id": unique_identifier,
    "plaintext": message,
    "sender": sender_identifier,
    "recipient": recipient_identifier,
    "sender_private_key_pem": private_key,
    "recipient_public_key_pem": public_key
}

All fields except job_id are passed as keyword arguments to
hybrid_crypto.encrypt_message().

Result format
-------------
Success:
    (job_id, EncryptedMessage)

Failure:
    (job_id, Exception)

Shutdown
--------
Put one None sentinel into the input queue for each running worker.
Workers process previously queued jobs before stopping.

The application must explicitly stop and join workers during shutdown.
"""

from __future__ import annotations

import queue
import threading
from typing import Any

# Import the module rather than the function directly.
# This allows late function lookup and independent unit testing
# through mocking.
from app.crypto import hybrid_crypto


# ---------------------------------------------------------------------------
# Threaded encryption worker
# ---------------------------------------------------------------------------

class EncryptionWorker(threading.Thread):
    """Process hybrid encryption jobs in a background thread."""

    def __init__(
        self,
        job_queue: queue.Queue,
        result_queue: queue.Queue,
    ) -> None:
        """Initialize the encryption worker.

        Args:
            job_queue:
                Thread-safe queue containing encryption job dictionaries
                or None as a shutdown signal.

            result_queue:
                Thread-safe queue receiving encryption results in the
                form (job_id, EncryptedMessage) or (job_id, Exception).

        Call start() to begin processing encryption jobs.
        """

        # A forgotten worker will not prevent the server from exiting.
        # Explicit shutdown is still required to finish pending jobs.
        super().__init__(
            name="EncryptionWorker",
            daemon=True,
        )

        self.job_queue = job_queue
        self.result_queue = result_queue

    # -----------------------------------------------------------------------
    # Main worker loop
    # -----------------------------------------------------------------------

    def run(self) -> None:
        """Continuously process encryption jobs until a stop signal."""

        while True:

            # Wait until an encryption job becomes available.
            job = self.job_queue.get()

            try:

                # None acts as the shutdown sentinel.
                if job is None:
                    return

                # Process the job and return its result.
                self.result_queue.put(self._process(job))

            finally:

                # Mark the queue item as completed, even if it failed
                # or was a shutdown signal.
                self.job_queue.task_done()

                # Release the worker's reference to sensitive job data.
                # This does not guarantee secure memory erasure.
                del job

    # -----------------------------------------------------------------------
    # Individual job processing
    # -----------------------------------------------------------------------

    @staticmethod
    def _process(job: Any) -> tuple[Any, Any]:
        """Process one encryption job.

        Args:
            job:
                A dictionary containing a job ID and arguments for
                hybrid_crypto.encrypt_message().

        Returns:
            On success:
                (job_id, EncryptedMessage)

            On failure:
                (job_id, Exception)

        Invalid jobs and ordinary encryption exceptions are returned
        as results instead of terminating the worker thread.
        """

        # Validate the job structure.
        if not isinstance(job, dict):
            return (
                None,
                TypeError(
                    "job must be a dict of encrypt_message() arguments"
                ),
            )

        # Copy the dictionary to avoid modifying the caller's data.
        kwargs = dict(job)

        # Extract the job identifier.
        job_id = kwargs.pop("job_id", None)

        try:

            # Delegate cryptographic operations to the hybrid module.
            # The hybrid module handles AES, RSA, signatures and
            # the other required message security operations.
            encrypted_message = hybrid_crypto.encrypt_message(
                **kwargs
            )

            return job_id, encrypted_message

        except Exception as exc:

            # Remove exception tracebacks and chained exceptions to
            # avoid unnecessarily retaining sensitive local variables.
            exc.__traceback__ = None
            exc.__cause__ = None
            exc.__context__ = None

            # Preserve the exception type for application error handling.
            # The API must not expose raw internal errors to clients.
            return job_id, exc

        finally:

            # Release the copied arguments containing plaintext
            # and private key material.
            kwargs.clear()
