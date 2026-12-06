"""
    Tests for :class:`WindowsLocalCommandRunner`.

    Tests use the real :mod:`subprocess` against harmless commands
    (``/bin/true``, ``/bin/false``, ``echo``, ``cat``) when those
    binaries are available on the host.  Where a deterministic outcome
    is hard to achieve in real subprocess (timeout, aspect ordering,
    elevation), :func:`unittest.mock.patch` is used instead.

    The test environment runs on macOS / Linux where the elevation
    probe naturally returns False; the elevation tests mock the
    detection helper to drive both the "elevated" and "not elevated"
    branches deterministically.
"""

import hashlib
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

from unittest import mock

from ccai import testbase

from ccai.interfaces.icommandrunner import (
    RunnerCapabilities,
    SecretArg,
    runner_capabilities,
)

from ccai.sysman.windows.runners.aspects import (
    WindowsPersistenceAspect,
    WindowsPersistenceAspectConfig,
)
from ccai.sysman.windows.runners.aspects.base import IWindowsExecutionAspect
from ccai.sysman.windows.runners.local import (
    _STREAM_THREAD_NAME_PREFIX,
    WindowsLocalCommandRunner,
    WindowsLocalRunnerConfig,
)
from ccai.sysman.windows.runners.models import (
    WindowsExecutionContext,
    WindowsRunResult,
)


def _resolve_binary(*candidates: str) -> str:
    """
        Pick the first executable path from ``candidates`` that
        exists on the current host, or return an empty string when
        none are available.
    """
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return ""


_ECHO = _resolve_binary("/bin/echo", "/usr/bin/echo")
_TRUE = _resolve_binary("/bin/true", "/usr/bin/true")
_FALSE = _resolve_binary("/bin/false", "/usr/bin/false")
_CAT = _resolve_binary("/bin/cat", "/usr/bin/cat")


def _has_binary(path: str) -> bool:
    """
        Return True when ``path`` is an executable file on disk.
    """
    if path is None or len(path) == 0:
        return False
    rtnval = os.path.isfile(path) and os.access(path, os.X_OK)
    return rtnval


def test_run_success_returns_zero_exit():
    """
        A command that exits zero must produce a result with
        ``exit_code == 0`` and ``success == True``.
    """
    if not _has_binary(_TRUE):
        return
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    result = runner.run([_TRUE])
    testbase.assert_equal(result.exit_code, 0)
    testbase.assert_true(result.success)
    testbase.assert_equal(result.transport, "local")
    testbase.assert_false(result.elevation_blocked)
    return


def test_run_failure_returns_nonzero_exit():
    """
        A command that exits non-zero must produce a result with a
        non-zero exit code and ``success == False``.
    """
    if not _has_binary(_FALSE):
        return
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    result = runner.run([_FALSE])
    testbase.assert_false(result.exit_code == 0)
    testbase.assert_false(result.success)
    return


def test_run_captures_stdout_and_stderr():
    """
        Stdout written by the child must appear in
        :attr:`WindowsRunResult.stdout`.
    """
    if not _has_binary(_ECHO):
        return
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    result = runner.run([_ECHO, "hello-windows"])
    testbase.assert_true("hello-windows" in result.stdout)
    testbase.assert_equal(result.stderr, "")
    return


def test_run_with_env_passes_env():
    """
        Caller-supplied env values must be visible to the child
        process when the runner merges with :data:`os.environ`.
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    completed = subprocess.CompletedProcess(
        args=["env"], returncode=0, stdout="WINDOWS_TEST_VAR=42\n", stderr="",
    )
    with mock.patch("subprocess.run", return_value=completed) as run_mock:
        runner.run(["env"], env={"WINDOWS_TEST_VAR": "42"})
    env_passed = run_mock.call_args.kwargs["env"]
    testbase.assert_equal(env_passed["WINDOWS_TEST_VAR"], "42")
    return


def test_run_with_cwd_uses_cwd():
    """
        The cwd argument must be forwarded to :func:`subprocess.run`.
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    completed = subprocess.CompletedProcess(
        args=["pwd"], returncode=0, stdout="/tmp\n", stderr="",
    )
    with mock.patch("subprocess.run", return_value=completed) as run_mock:
        runner.run(["pwd"], cwd="/tmp")
    testbase.assert_equal(run_mock.call_args.kwargs["cwd"], "/tmp")
    return


def test_run_with_stdin_passes_stdin():
    """
        Stdin payload must be piped to the child.
    """
    if not _has_binary(_CAT):
        return
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    result = runner.run([_CAT], stdin="windows-stdin-payload")
    testbase.assert_equal(result.exit_code, 0)
    testbase.assert_true("windows-stdin-payload" in result.stdout)
    return


def test_run_does_not_prepend_sudo_or_anything_when_elevated():
    """
        Unlike Ubuntu/macOS, Windows MUST NOT prepend any privilege
        command to the argv when ``elevated=True``.  The argv passes
        through unmodified.
    """
    completed = subprocess.CompletedProcess(
        args=["whoami"], returncode=0, stdout="ADMIN", stderr="",
    )
    with mock.patch.object(
        WindowsLocalCommandRunner, "_detect_elevation", return_value=True,
    ):
        with mock.patch("subprocess.run", return_value=completed) as run_mock:
            runner_admin = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
            runner_admin.run(["whoami"], elevated=True)
    actual_args = run_mock.call_args.args[0]
    testbase.assert_equal(actual_args, ["whoami"])
    return


def test_run_with_timeout_returns_timed_out_true():
    """
        A subprocess timeout must surface as ``timed_out=True`` and
        ``exit_code=-1``.
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    expired = subprocess.TimeoutExpired(cmd=["sleep", "10"], timeout=1.0)
    with mock.patch("subprocess.run", side_effect=expired):
        result = runner.run(["sleep", "10"], timeout=1.0)
    testbase.assert_true(result.timed_out)
    testbase.assert_equal(result.exit_code, -1)
    testbase.assert_false(result.success)
    return


def test_run_with_on_output_callback_streams():
    """
        The ``on_output`` callback must receive the captured stdout.
    """
    chunks_out: list = []
    chunks_err: list = []
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    completed = subprocess.CompletedProcess(
        args=["echo"], returncode=0, stdout="hi", stderr="warn",
    )
    with mock.patch("subprocess.run", return_value=completed):
        runner.run(
            ["echo"],
            on_output=chunks_out.append,
            on_error=chunks_err.append,
        )
    testbase.assert_equal(chunks_out, ["hi"])
    testbase.assert_equal(chunks_err, ["warn"])
    return


def test_run_without_capture_does_not_collect():
    """
        ``capture_output=False`` must not raise and must produce a
        result; ``stdout`` and ``stderr`` are empty under capture-off
        because the child writes to the parent's tty.
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    completed = subprocess.CompletedProcess(
        args=["echo"], returncode=0, stdout=None, stderr=None,
    )
    with mock.patch("subprocess.run", return_value=completed) as run_mock:
        result = runner.run(["echo", "off"], capture_output=False)
    testbase.assert_equal(result.exit_code, 0)
    testbase.assert_equal(result.stdout, "")
    testbase.assert_equal(result.stderr, "")
    testbase.assert_equal(run_mock.call_args.kwargs["capture_output"], False)
    return


def test_run_missing_executable_returns_nonzero():
    """
        A missing executable must produce a non-zero result rather
        than raising.
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    result = runner.run(["/no/such/binary/zzz"])
    testbase.assert_false(result.exit_code == 0)
    testbase.assert_false(result.success)
    return


def test_run_dry_run_skips_subprocess():
    """
        Dry-run mode must not invoke :func:`subprocess.run`.
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig(dry_run=True))
    with mock.patch("subprocess.run") as run_mock:
        result = runner.run(["rm", "-rf", "/tmp/junk"])
    testbase.assert_true(result.dry_run)
    testbase.assert_equal(result.exit_code, 0)
    run_mock.assert_not_called()
    return


def test_metrics_track_success_and_failure():
    """
        Successful and failed runs must each increment the
        appropriate metrics counter.
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    ok = subprocess.CompletedProcess(
        args=["t"], returncode=0, stdout="", stderr="",
    )
    bad = subprocess.CompletedProcess(
        args=["f"], returncode=1, stdout="", stderr="bad",
    )
    with mock.patch("subprocess.run", side_effect=[ok, bad]):
        runner.run(["t"])
        runner.run(["f"])
    metrics = runner.get_metrics()
    testbase.assert_equal(metrics.success_count, 1)
    testbase.assert_equal(metrics.failure_count, 1)
    testbase.assert_equal(metrics.last_error, "bad")
    return


def test_aspect_invocation_order():
    """
        Aspects must run before-execute in registration order and
        after-execute in reverse.
    """
    events: list = []

    class _Recorder:
        enabled = True

        def __init__(self, name: str) -> None:
            self._name = name
            return

        def before_execute(self, context: WindowsExecutionContext) -> None:
            events.append(("before", self._name))
            return

        def after_execute(
            self,
            context: WindowsExecutionContext,
            result: WindowsRunResult,
        ) -> WindowsRunResult:
            events.append(("after", self._name))
            return result

    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    aspect_a = _Recorder(name="A")
    aspect_b = _Recorder(name="B")
    runner.add_aspect(aspect_a)
    runner.add_aspect(aspect_b)

    completed = subprocess.CompletedProcess(
        args=["echo"], returncode=0, stdout="", stderr="",
    )
    with mock.patch("subprocess.run", return_value=completed):
        runner.run(["echo"])

    expected = [
        ("before", "A"),
        ("before", "B"),
        ("after", "B"),
        ("after", "A"),
    ]
    testbase.assert_equal(events, expected)
    testbase.assert_true(isinstance(aspect_a, IWindowsExecutionAspect))
    return


def test_elevation_check_at_construction():
    """
        Construction must call the elevation probe exactly once and
        cache the result on :attr:`is_elevated`.
    """
    with mock.patch.object(
        WindowsLocalCommandRunner,
        "_detect_elevation",
        return_value=False,
    ) as detect_mock:
        runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    testbase.assert_equal(detect_mock.call_count, 1)
    testbase.assert_false(runner.is_elevated)

    with mock.patch.object(
        WindowsLocalCommandRunner,
        "_detect_elevation",
        return_value=True,
    ) as detect_mock_admin:
        runner_admin = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    testbase.assert_equal(detect_mock_admin.call_count, 1)
    testbase.assert_true(runner_admin.is_elevated)
    return


def test_run_with_elevated_returns_failed_when_not_elevated():
    """
        When the host is NOT elevated and ``elevated=True`` is
        requested, :meth:`run` must return a failure result with
        ``elevation_blocked=True`` and exit code -1, WITHOUT invoking
        :func:`subprocess.run`.
    """
    with mock.patch.object(
        WindowsLocalCommandRunner,
        "_detect_elevation",
        return_value=False,
    ):
        runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())

    with mock.patch("subprocess.run") as run_mock:
        result = runner.run(["whoami"], elevated=True)

    testbase.assert_true(result.elevation_blocked)
    testbase.assert_equal(result.exit_code, -1)
    testbase.assert_false(result.success)
    testbase.assert_true("not elevated" in result.stderr.lower())
    run_mock.assert_not_called()
    return


def test_run_with_elevated_succeeds_when_elevated():
    """
        When the host IS elevated, ``elevated=True`` must NOT block;
        the runner forwards the argv to :func:`subprocess.run`
        unchanged.
    """
    with mock.patch.object(
        WindowsLocalCommandRunner,
        "_detect_elevation",
        return_value=True,
    ):
        runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())

    completed = subprocess.CompletedProcess(
        args=["whoami"], returncode=0, stdout="ADMIN", stderr="",
    )
    with mock.patch("subprocess.run", return_value=completed) as run_mock:
        result = runner.run(["whoami"], elevated=True)

    testbase.assert_false(result.elevation_blocked)
    testbase.assert_equal(result.exit_code, 0)
    testbase.assert_true(result.success)
    forwarded_args = run_mock.call_args.args[0]
    testbase.assert_equal(forwarded_args, ["whoami"])
    return


def test_run_with_elevated_skips_check_when_skip_flag_set():
    """
        ``WindowsLocalRunnerConfig.skip_elevation_check=True`` must
        bypass the pre-check and forward the argv even when the host
        is not elevated.
    """
    with mock.patch.object(
        WindowsLocalCommandRunner,
        "_detect_elevation",
        return_value=False,
    ):
        runner = WindowsLocalCommandRunner(
            WindowsLocalRunnerConfig(skip_elevation_check=True),
        )

    completed = subprocess.CompletedProcess(
        args=["whoami"], returncode=0, stdout="USER", stderr="",
    )
    with mock.patch("subprocess.run", return_value=completed) as run_mock:
        result = runner.run(["whoami"], elevated=True)

    testbase.assert_false(result.elevation_blocked)
    testbase.assert_equal(result.exit_code, 0)
    run_mock.assert_called_once()
    return


def test_creation_flags_include_no_window_when_configured():
    """
        On Windows hosts, ``suppress_console_window=True`` must
        translate to ``CREATE_NO_WINDOW`` in the
        :func:`subprocess.run` call.

        On non-Windows hosts the runner forwards ``creationflags=0``;
        the test asserts that the flag value has the right shape and
        that it is forwarded as a kwarg.
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig(
        suppress_console_window=True,
    ))
    completed = subprocess.CompletedProcess(
        args=["echo"], returncode=0, stdout="", stderr="",
    )
    with mock.patch("platform.system", return_value="Windows"):
        no_window_value = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        with mock.patch.object(
            subprocess, "CREATE_NO_WINDOW", no_window_value, create=True,
        ):
            with mock.patch("subprocess.run", return_value=completed) as run_mock:
                runner.run(["echo"])
    forwarded_flags = run_mock.call_args.kwargs.get("creationflags")
    testbase.assert_equal(forwarded_flags, no_window_value)
    return


def test_creation_flags_zero_when_suppress_disabled():
    """
        ``suppress_console_window=False`` must force
        ``creationflags=0`` even on Windows.
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig(
        suppress_console_window=False,
    ))
    completed = subprocess.CompletedProcess(
        args=["echo"], returncode=0, stdout="", stderr="",
    )
    with mock.patch("platform.system", return_value="Windows"):
        with mock.patch("subprocess.run", return_value=completed) as run_mock:
            runner.run(["echo"])
    forwarded_flags = run_mock.call_args.kwargs.get("creationflags")
    testbase.assert_equal(forwarded_flags, 0)
    return


def test_elevation_block_count_increments_on_block():
    """
        Each blocked-elevation refusal must increment the metrics
        counter ``elevation_block_count``.
    """
    with mock.patch.object(
        WindowsLocalCommandRunner,
        "_detect_elevation",
        return_value=False,
    ):
        runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())

    runner.run(["whoami"], elevated=True)
    runner.run(["whoami"], elevated=True)

    metrics = runner.get_metrics()
    testbase.assert_equal(metrics.elevation_block_count, 2)
    testbase.assert_equal(metrics.failure_count, 2)
    return


# ----------------------------------------------------------------------
# Regression tests: Mythos scan 2026-12
# ----------------------------------------------------------------------


def test_run_undecodable_output_does_not_raise():
    """
        MYT-647: a byte that is not valid in the output encoding (0x81
        is undefined in cp1252) must not raise UnicodeDecodeError out
        of ``run``.  By default it is kept as a lone surrogate
        (``surrogateescape``); CRLF is still normalised to LF.
    """
    runner = WindowsLocalCommandRunner(
        WindowsLocalRunnerConfig(output_encoding="cp1252"),
    )
    completed = subprocess.CompletedProcess(
        args=["tool"],
        returncode=0,
        stdout=b"na\x81me\r\nsecond\r\n",
        stderr=b"",
    )
    with mock.patch("subprocess.run", return_value=completed) as run_mock:
        result = runner.run(["tool"])
    testbase.assert_equal(result.exit_code, 0)
    testbase.assert_equal(result.stdout, "na\udc81me\nsecond\n")
    testbase.assert_equal(result.stderr, "")
    testbase.assert_true("text" not in run_mock.call_args.kwargs)

    replacing = WindowsLocalCommandRunner(
        WindowsLocalRunnerConfig(
            output_encoding="cp1252", decode_errors="replace",
        ),
    )
    with mock.patch("subprocess.run", return_value=completed):
        replaced = replacing.run(["tool"])
    testbase.assert_equal(replaced.stdout, "na\ufffdme\nsecond\n")
    return


def test_run_output_encoding_is_configurable():
    """
        MYT-647: the output is decoded with ``config.output_encoding``
        (console tools usually write the OEM code page: 0x81 is
        u-umlaut in cp850).
    """
    runner = WindowsLocalCommandRunner(
        WindowsLocalRunnerConfig(output_encoding="cp850"),
    )
    completed = subprocess.CompletedProcess(
        args=["tool"], returncode=0, stdout=b"M\x81ller\n", stderr=b"",
    )
    with mock.patch("subprocess.run", return_value=completed):
        result = runner.run(["tool"])
    testbase.assert_equal(result.stdout, "M\u00fcller\n")
    return


def test_run_stdin_is_encoded_to_bytes():
    """
        MYT-647: the stdin payload is encoded with the same encoding
        and handed to the child as bytes.
    """
    runner = WindowsLocalCommandRunner(
        WindowsLocalRunnerConfig(output_encoding="cp850"),
    )
    completed = subprocess.CompletedProcess(
        args=["tool"], returncode=0, stdout=b"", stderr=b"",
    )
    with mock.patch("subprocess.run", return_value=completed) as run_mock:
        runner.run(["tool"], stdin="p\u00e4ss")
    testbase.assert_equal(
        run_mock.call_args.kwargs["input"], "p\u00e4ss".encode("cp850"),
    )
    return


# ----------------------------------------------------------------------
# W11 F2: foundations 1.4.0 runner capabilities
#
# Real-subprocess tests use ``sys.executable`` one-liners so they run
# the same way on Linux, macOS and Windows.
# ----------------------------------------------------------------------


class _ListSink:
    """
        In-memory replacement for a JSON-line file sink.
    """

    def __init__(self) -> None:
        self.lines: list[str] = []
        return

    def write(self, line: str) -> None:
        self.lines.append(line)
        return


class _RecordCollector(logging.Handler):
    """
        Logging handler that keeps every formatted record.
    """

    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.messages: list[str] = []
        return

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())
        return


class _ContextRecorder:
    """
        Aspect that keeps ``repr()`` of every context and result it
        sees.
    """

    enabled = True

    def __init__(self) -> None:
        self.seen: list[str] = []
        return

    def before_execute(self, context: WindowsExecutionContext) -> None:
        self.seen.append(repr(context))
        return

    def after_execute(
        self,
        context: WindowsExecutionContext,
        result: WindowsRunResult,
    ) -> WindowsRunResult:
        self.seen.append(repr(context))
        self.seen.append(repr(result))
        return result


def _python_argv(code: str, *extra: str) -> list:
    """
        Build an argv that runs ``code`` with the test interpreter.
    """
    rtnval = [sys.executable, "-B", "-c", code]
    rtnval.extend(extra)
    return rtnval


def _digest(text: str) -> str:
    """
        Return the SHA-256 hex digest of ``text`` (ASCII).
    """
    rtnval = hashlib.sha256(text.encode("ascii")).hexdigest()
    return rtnval


def _stream_threads_alive() -> list:
    """
        Return the runner's streaming helper threads that are still
        alive.
    """
    rtnval = []
    for nxt_thread in threading.enumerate():
        if nxt_thread.name.startswith(_STREAM_THREAD_NAME_PREFIX):
            if nxt_thread.is_alive():
                rtnval.append(nxt_thread)
    return rtnval


def _run_observed(runner: WindowsLocalCommandRunner, args: list, **kwargs):
    """
        Run ``args`` with a persistence aspect, a context recorder and
        a DEBUG log collector attached, and return everything they
        saw together with the result.
    """
    sink = _ListSink()
    recorder = _ContextRecorder()
    runner.add_aspect(WindowsPersistenceAspect(WindowsPersistenceAspectConfig(sink=sink)))
    runner.add_aspect(recorder)

    collector = _RecordCollector()
    root_logger = logging.getLogger()
    previous_level = root_logger.level
    root_logger.addHandler(collector)
    root_logger.setLevel(logging.DEBUG)
    try:
        result = runner.run(args, **kwargs)
    finally:
        root_logger.removeHandler(collector)
        root_logger.setLevel(previous_level)

    observed = list(sink.lines) + list(recorder.seen) + list(collector.messages)
    observed.append(repr(result))
    observed.append(repr(result.command))
    observed.append(result.stderr)
    observed.append(repr(runner.get_metrics()))
    return result, observed


def test_capabilities_declares_all_flags():
    """
        W11 F2: the local runner declares every foundations 1.4.0
        capability, read through ``runner_capabilities``.
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    declared = runner_capabilities(runner)
    expected = RunnerCapabilities(
        private_stdin=True,
        binary_stdin=True,
        streaming_output=True,
        secret_args=True,
    )
    testbase.assert_equal(declared, expected)
    testbase.assert_true(isinstance(runner.capabilities, RunnerCapabilities))
    return


def test_binary_stdin_round_trips_through_real_subprocess():
    """
        W11 F2 (binary_stdin): ``bytes`` stdin reaches the child
        unchanged (every byte value, NUL, CR, LF) and
        ``capture_bytes=True`` returns the raw stdout in
        ``stdout_bytes``.
    """
    payload = bytes(range(256)) + b"\r\n\x00tail\n\r"
    code = "import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())"
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())

    result = runner.run(_python_argv(code), stdin=payload, capture_bytes=True)
    testbase.assert_equal(result.exit_code, 0)
    testbase.assert_equal(result.stdout_bytes, payload)

    streamed = runner.run(
        _python_argv(code), stdin=payload, capture_bytes=True, stream_output=True,
    )
    testbase.assert_equal(streamed.exit_code, 0)
    testbase.assert_equal(streamed.stdout_bytes, payload)
    testbase.assert_equal(streamed.stdout, result.stdout)
    return


def test_capture_bytes_keeps_decoded_stdout():
    """
        W11 F2 (binary_stdin): with ``capture_bytes=True`` ``stdout``
        is still decoded the usual way (CRLF to LF, surrogateescape)
        while ``stdout_bytes`` holds the bytes as written.
    """
    raw = b"na\x81me\r\nsecond\r\n"
    code = "import sys; sys.stdout.buffer.write({!r})".format(raw)
    runner = WindowsLocalCommandRunner(
        WindowsLocalRunnerConfig(output_encoding="cp1252"),
    )
    for stream_output in (False, True):
        result = runner.run(
            _python_argv(code), capture_bytes=True, stream_output=stream_output,
        )
        testbase.assert_equal(result.exit_code, 0)
        testbase.assert_equal(result.stdout, "na\udc81me\nsecond\n")
        testbase.assert_equal(result.stdout_bytes, raw)
    return


def test_text_stdin_path_is_unchanged():
    """
        W11 F2: ``str`` stdin without ``capture_bytes`` is encoded
        exactly as before and leaves ``stdout_bytes`` unset; ``bytes``
        stdin is handed to :func:`subprocess.run` unchanged (no
        encoding, no line-ending translation).
    """
    runner = WindowsLocalCommandRunner(
        WindowsLocalRunnerConfig(output_encoding="cp850"),
    )
    completed = subprocess.CompletedProcess(
        args=["tool"], returncode=0, stdout=b"out\r\n", stderr=b"",
    )
    with mock.patch("subprocess.run", return_value=completed) as run_mock:
        text_result = runner.run(["tool"], stdin="päss\nline")
    testbase.assert_equal(
        run_mock.call_args.kwargs["input"],
        "päss\nline".replace("\n", os.linesep).encode("cp850"),
    )
    testbase.assert_equal(text_result.stdout, "out\n")
    testbase.assert_equal(text_result.stdout_bytes, None)

    with mock.patch("subprocess.run", return_value=completed) as run_mock:
        bytes_result = runner.run(["tool"], stdin=b"\xff\nraw\r\n", capture_bytes=True)
    testbase.assert_equal(run_mock.call_args.kwargs["input"], b"\xff\nraw\r\n")
    testbase.assert_equal(bytes_result.stdout_bytes, b"out\r\n")
    return


def test_capture_bytes_without_capture_output_stays_none():
    """
        W11 F2: with ``capture_output=False`` nothing is captured, so
        ``stdout_bytes`` stays ``None``.
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    completed = subprocess.CompletedProcess(
        args=["echo"], returncode=0, stdout=None, stderr=None,
    )
    with mock.patch("subprocess.run", return_value=completed):
        result = runner.run(["echo"], capture_output=False, capture_bytes=True)
    testbase.assert_equal(result.stdout_bytes, None)
    return


def test_stream_output_delivers_chunks_before_completion():
    """
        W11 F2 (streaming_output): the child writes ``first``, then
        waits until the test's ``on_output`` callback has seen it
        (signalled through a marker file) before writing ``ack``.
        Without streaming the callback would only run after the child
        exited, so the child would give up and write ``noack``.
    """
    code = (
        "import os, sys, time\n"
        "sys.stdout.write('first\\n'); sys.stdout.flush()\n"
        "end = time.monotonic() + 20\n"
        "while time.monotonic() < end and not os.path.exists(sys.argv[1]):\n"
        "    time.sleep(0.05)\n"
        "sys.stdout.write('ack\\n' if os.path.exists(sys.argv[1]) else 'noack\\n')\n"
        "sys.stderr.write('done\\n')\n"
    )
    work_dir = tempfile.mkdtemp(prefix="sysman-windows-stream-")
    marker = os.path.join(work_dir, "seen")
    chunks_out: list = []
    chunks_err: list = []

    def _on_output(text: str) -> None:
        chunks_out.append(text)
        if "first" in "".join(chunks_out) and not os.path.exists(marker):
            with open(marker, "w") as marker_file:
                marker_file.write("1")
        return

    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    try:
        result = runner.run(
            _python_argv(code, marker),
            on_output=_on_output,
            on_error=chunks_err.append,
            stream_output=True,
            timeout=60.0,
        )
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)

    testbase.assert_equal(result.exit_code, 0)
    testbase.assert_false(result.timed_out)
    testbase.assert_equal(result.stdout, "first\nack\n")
    testbase.assert_equal("".join(chunks_out), result.stdout)
    testbase.assert_equal("".join(chunks_err), result.stderr)
    testbase.assert_equal(result.stderr, "done\n")
    testbase.assert_equal(_stream_threads_alive(), [])
    return


def test_stream_output_timeout_stops_child_and_joins_threads():
    """
        W11 F2 (streaming_output): the timeout still stops the child;
        the partial output is in the result and was streamed, and the
        reader threads are joined.
    """
    code = (
        "import sys, time\n"
        "sys.stdout.write('partial\\n'); sys.stdout.flush()\n"
        "time.sleep(60)\n"
    )
    chunks_out: list = []
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())

    start = time.monotonic()
    result = runner.run(
        _python_argv(code),
        on_output=chunks_out.append,
        stream_output=True,
        capture_bytes=True,
        timeout=2.0,
    )
    elapsed = time.monotonic() - start

    testbase.assert_true(result.timed_out)
    testbase.assert_equal(result.exit_code, -1)
    testbase.assert_false(result.success)
    testbase.assert_equal(result.stdout, "partial\n")
    testbase.assert_equal(result.stderr, "Command timed out")
    testbase.assert_true(result.stdout_bytes.strip() == b"partial")
    testbase.assert_equal("".join(chunks_out), "partial\n")
    testbase.assert_true(elapsed < 30.0)
    testbase.assert_equal(_stream_threads_alive(), [])
    testbase.assert_equal(runner.get_metrics().timeout_count, 1)
    return


def test_stream_output_large_stdin_does_not_deadlock():
    """
        W11 F2 (streaming_output): a stdin payload larger than a pipe
        buffer is fed while the output is read, so a child that echoes
        it back does not deadlock.
    """
    payload = b"0123456789abcdef" * 65536
    code = (
        "import sys\n"
        "data = sys.stdin.buffer.read()\n"
        "sys.stdout.buffer.write(data)\n"
    )
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    result = runner.run(
        _python_argv(code),
        stdin=payload,
        capture_bytes=True,
        stream_output=True,
        timeout=60.0,
    )
    testbase.assert_equal(result.exit_code, 0)
    testbase.assert_false(result.timed_out)
    testbase.assert_equal(result.stdout_bytes, payload)
    return


def test_stream_output_callback_error_stops_child():
    """
        W11 F2 (streaming_output): an exception raised by a callback
        propagates out of ``run`` after the child is stopped and the
        threads are joined.
    """
    code = (
        "import sys, time\n"
        "sys.stdout.write('go\\n'); sys.stdout.flush()\n"
        "time.sleep(60)\n"
    )

    def _boom(text: str) -> None:
        raise RuntimeError("callback failed")

    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    start = time.monotonic()
    raised = None
    try:
        runner.run(_python_argv(code), on_output=_boom, stream_output=True)
    except RuntimeError as rterr:
        raised = rterr
    elapsed = time.monotonic() - start
    testbase.assert_true(raised is not None)
    testbase.assert_true(elapsed < 30.0)
    testbase.assert_equal(_stream_threads_alive(), [])
    return


def test_stream_output_missing_executable_returns_127():
    """
        W11 F2 (streaming_output): a missing executable gives the same
        exit-code-127 result as the non-streaming path.
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    result = runner.run(["/no/such/binary/zzz"], stream_output=True)
    testbase.assert_equal(result.exit_code, 127)
    testbase.assert_false(result.success)
    return


def test_stream_output_without_capture_uses_plain_run():
    """
        W11 F2: ``stream_output=True`` with ``capture_output=False``
        keeps the inherited-output path (:func:`subprocess.run`).
    """
    runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    completed = subprocess.CompletedProcess(
        args=["echo"], returncode=0, stdout=None, stderr=None,
    )
    with mock.patch("subprocess.run", return_value=completed) as run_mock:
        result = runner.run(["echo"], capture_output=False, stream_output=True)
    testbase.assert_equal(result.exit_code, 0)
    testbase.assert_equal(run_mock.call_args.kwargs["capture_output"], False)
    return


def test_secret_arg_reaches_child_but_no_record():
    """
        W11 F2 (secret_args): the child receives the real value of a
        :class:`SecretArg`, but the value appears in no result
        ``command``, persistence record, aspect context/result repr
        or log record.  ``command`` holds the redacted argv.
    """
    secret_value = "s3cr3t-arg-7f2c"
    # The child compares a digest so the value itself is not in argv.
    code = (
        "import hashlib, sys; "
        "sys.exit(0 if hashlib.sha256(sys.argv[1].encode()).hexdigest() == {!r} else 3)"
    ).format(_digest(secret_value))
    args = _python_argv(code, SecretArg(secret_value))

    for stream_output in (False, True):
        runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
        result, observed = _run_observed(runner, args, stream_output=stream_output)
        testbase.assert_equal(result.exit_code, 0)
        testbase.assert_equal(result.command[-1], "***")
        testbase.assert_equal(result.command[:-1], args[:-1])
        for text in observed:
            testbase.assert_true(secret_value not in text)
    return


def test_secret_arg_redacted_in_synthetic_results():
    """
        W11 F2 (secret_args): dry-run, elevation-blocked and
        missing-executable results also hold the redacted argv, and
        the missing-executable error does not show the value.
    """
    secret_value = "s3cr3t-arg-91ad"

    dry_runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig(dry_run=True))
    dry_result, dry_observed = _run_observed(
        dry_runner, ["tool", SecretArg(secret_value)],
    )
    testbase.assert_equal(dry_result.command, ["tool", "***"])

    with mock.patch.object(
        WindowsLocalCommandRunner, "_detect_elevation", return_value=False,
    ):
        blocked_runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    blocked_result, blocked_observed = _run_observed(
        blocked_runner, ["tool", SecretArg(secret_value)], elevated=True,
    )
    testbase.assert_true(blocked_result.elevation_blocked)
    testbase.assert_equal(blocked_result.command, ["tool", "***"])

    missing_runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
    missing_result, missing_observed = _run_observed(
        missing_runner, [SecretArg("/no/such/" + secret_value)],
    )
    testbase.assert_equal(missing_result.exit_code, 127)
    testbase.assert_equal(missing_result.command, ["***"])

    for text in dry_observed + blocked_observed + missing_observed:
        testbase.assert_true(secret_value not in text)
    return


def test_private_stdin_reaches_child_but_no_record():
    """
        W11 F2 (private_stdin): stdin reaches the child's standard
        input, and appears in no argv, context, result, persistence
        record or log record.
    """
    secret_value = "stdin-s3cr3t-5be0"
    # The child compares a digest so the value itself is not in argv.
    code = (
        "import hashlib, sys; "
        "sys.exit(0 if hashlib.sha256(sys.stdin.buffer.read()).hexdigest() == {!r} else 3)"
    ).format(_digest(secret_value))
    args = _python_argv(code)

    for stream_output in (False, True):
        for payload in (secret_value, secret_value.encode("ascii")):
            runner = WindowsLocalCommandRunner(WindowsLocalRunnerConfig())
            result, observed = _run_observed(
                runner, args, stdin=payload, stream_output=stream_output,
            )
            testbase.assert_equal(result.exit_code, 0)
            testbase.assert_equal(result.command, args)
            for text in observed:
                testbase.assert_true(secret_value not in text)
    return


def test_private_stdin_encode_error_does_not_show_payload():
    """
        W11 F2 (private_stdin): a stdin character the output encoding
        cannot represent still raises :class:`UnicodeEncodeError`
        before anything runs, but the error carries no part of the
        payload (no ``object``, no character in the message, no
        chained original).
    """
    payload = "pw-s3cr3t-中-tail"
    runner = WindowsLocalCommandRunner(
        WindowsLocalRunnerConfig(output_encoding="ascii"),
    )
    raised = None
    with mock.patch("subprocess.run") as run_mock:
        try:
            runner.run(["tool"], stdin=payload)
        except UnicodeEncodeError as uee:
            raised = uee
    testbase.assert_true(raised is not None)
    run_mock.assert_not_called()
    testbase.assert_equal(raised.object, "")
    testbase.assert_equal(raised.start, 10)
    testbase.assert_true(raised.__context__ is None)
    message = str(raised)
    testbase.assert_true("s3cr3t" not in message)
    testbase.assert_true("中" not in message)
    testbase.assert_true("\\u4e2d" not in message)
    return
