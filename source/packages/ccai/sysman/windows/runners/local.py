"""
    Local command runner for Windows.

    :class:`WindowsLocalCommandRunner` implements
    :class:`ccai.interfaces.icommandrunner.ICommandRunner` using
    Python's :mod:`subprocess` module.

    Windows has no shell-mediated privilege elevation analogous to
    ``sudo``.  The calling process must already be running with an
    Administrator (UAC-elevated) token.  The runner detects elevation
    at construction time and caches the result; ``run`` calls that
    pass ``elevated=True`` while the host process is NOT elevated
    return a typed FAILED :class:`WindowsRunResult` with
    ``elevation_blocked=True`` and ``exit_code=-1`` rather than
    raising or silently falling back.

    The runner supports the standard aspect-composition hooks
    (``add_aspect`` / ``remove_aspect``) and tracks per-instance
    reliability metrics for parity with
    :class:`WindowsSshCommandRunner`.

    The runner declares every optional foundations 1.4.0 capability
    (:class:`ccai.interfaces.icommandrunner.RunnerCapabilities`) on
    every platform it runs on:

    - ``private_stdin``: ``stdin`` is written to the child's standard
      input pipe only.  It is never put in argv, the execution
      context, a result, a log line or an error message.
    - ``binary_stdin``: ``stdin`` may be ``bytes`` (sent unchanged)
      and ``capture_bytes=True`` fills
      :attr:`WindowsRunResult.stdout_bytes` with the raw output.
    - ``streaming_output``: ``stream_output=True`` runs the child
      with :class:`subprocess.Popen` and reader threads, so
      ``on_output`` / ``on_error`` receive text chunks as they
      arrive.
    - ``secret_args``: :class:`ccai.interfaces.icommandrunner.SecretArg`
      argv elements are replaced by
      :func:`ccai.interfaces.icommandrunner.redact_argv` in every
      result ``command`` (and so in every aspect record).  The child
      process still receives the real values.
"""

import codecs
import ctypes
import errno
import locale
import logging
import os
import platform
import queue
import subprocess
import threading
import time

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Optional, Union

from ccai.interfaces.icommandrunner import RunnerCapabilities, redact_argv

from ccai.sysman.windows.runners.models import (
    WindowsExecutionContext,
    WindowsRunResult,
    WindowsSshReliabilityMetrics,
)


if TYPE_CHECKING:
    from ccai.sysman.windows.runners.aspects.base import IWindowsExecutionAspect


__all__ = [
    "WindowsLocalCommandRunner",
    "WindowsLocalRunnerConfig",
]


LOGGER = logging.getLogger(__name__)


_ELEVATION_BLOCKED_MESSAGE = (
    "Process is not elevated; cannot satisfy elevated=True. "
    "Run as Administrator."
)

_TIMED_OUT_MESSAGE = "Command timed out"

# The features this runner delivers on Windows, Linux and macOS.
_LOCAL_RUNNER_CAPABILITIES = RunnerCapabilities(
    private_stdin=True,
    binary_stdin=True,
    streaming_output=True,
    secret_args=True,
)

# Streaming (``stream_output=True``) settings.
_STREAM_READ_SIZE = 65536
_STREAM_JOIN_GRACE_SECONDS = 5.0
_STREAM_THREAD_NAME_PREFIX = "WindowsLocalCommandRunner-stream"


def _pump_stream(stream: Any, stream_name: str, chunk_queue: queue.Queue) -> None:
    """
        Reader-thread body: put each chunk read from ``stream`` on
        ``chunk_queue`` as ``(stream_name, bytes)`` and finish with
        ``(stream_name, None)`` at end of file.

        :param stream: The child's binary stdout or stderr pipe.
        :param stream_name: ``"stdout"`` or ``"stderr"``.
        :param chunk_queue: The queue the runner reads from.
    """
    try:
        while True:
            data = stream.read1(_STREAM_READ_SIZE)
            if len(data) == 0:
                break
            chunk_queue.put((stream_name, data))
    finally:
        chunk_queue.put((stream_name, None))
    return


def _feed_stdin(stream: Any, payload: bytes) -> None:
    """
        Writer-thread body: write ``payload`` to the child's stdin
        pipe and close it.

        A child that exits (or closes its stdin) before reading
        everything is not an error, exactly as in
        :meth:`subprocess.Popen.communicate`: ``BrokenPipeError`` and
        ``EINVAL`` (how Windows reports it) are ignored.

        :param stream: The child's binary stdin pipe.
        :param payload: The bytes to send.
    """
    try:
        stream.write(payload)
    except BrokenPipeError:
        pass
    except OSError as ose:
        if ose.errno != errno.EINVAL:
            raise

    try:
        stream.close()
    except BrokenPipeError:
        pass
    except OSError as ose:
        if ose.errno != errno.EINVAL:
            raise
    return


class _StreamState:
    """
        Per-stream bookkeeping for ``stream_output=True``: keeps the
        raw chunks for the final result and hands decoded text chunks
        to the caller's callback.

        The text chunks are decoded incrementally with the runner's
        output encoding and error handler, and line endings are
        normalised to LF exactly as :meth:`_decode_output` does.  A
        trailing CR is held back until the next chunk so a CRLF split
        across two reads still becomes one LF; the concatenated chunks
        therefore equal the decoded ``stdout`` / ``stderr`` text.
    """

    def __init__(
        self,
        *,
        callback: Optional[Callable[[str], None]],
        encoding: str,
        errors: str,
    ) -> None:
        """
            :param callback: ``on_output`` / ``on_error``, or ``None``.
            :param encoding: The output encoding.
            :param errors: The decode error handler.
        """
        self.chunks: list[bytes] = []
        self.finished: bool = False
        self._callback = callback
        decoder_factory = codecs.getincrementaldecoder(encoding)
        self._decoder = decoder_factory(errors=errors)
        self._pending_cr: str = ""
        return

    def feed(self, data: Optional[bytes]) -> None:
        """
            Record one chunk and pass its text to the callback.

            :param data: The chunk, or ``None`` at end of stream.
        """
        if self.finished is True:
            return

        if data is None:
            self.finished = True
            text = self._decoder.decode(b"", True)
        else:
            self.chunks.append(data)
            text = self._decoder.decode(data, False)

        text = self._pending_cr + text
        self._pending_cr = ""
        if self.finished is False and text.endswith("\r"):
            text = text[:-1]
            self._pending_cr = "\r"

        text = text.replace("\r\n", "\n").replace("\r", "\n")
        if self._callback is not None and len(text) > 0:
            self._callback(text)
        return

    def raw(self) -> bytes:
        """
            :returns: Every byte received so far.
        """
        rtnval = b"".join(self.chunks)
        return rtnval


@dataclass
class WindowsLocalRunnerConfig:
    """
        Configuration for :class:`WindowsLocalCommandRunner`.

        :param dry_run: When True, no subprocess is spawned and a
                        synthetic success result is returned.
        :param merge_env_with_process: When True (the default), an
                                       explicit ``env`` is merged with
                                       :data:`os.environ`.  When False,
                                       ``env`` replaces the process
                                       env entirely (the standard
                                       :func:`subprocess.run` semantic).
        :param suppress_console_window: When True (the default), the
                                        runner passes
                                        ``CREATE_NO_WINDOW`` to
                                        :func:`subprocess.run` on
                                        Windows hosts to suppress the
                                        console flash that GUI-mode
                                        Python interpreters would
                                        otherwise produce when
                                        invoking console commands.
                                        Has no effect on non-Windows
                                        hosts.
        :param skip_elevation_check: When True, the runner does not
                                     enforce the elevation pre-check
                                     and forwards ``elevated=True``
                                     through to the subprocess
                                     unchanged.  Intended for
                                     constrained-runtime hosts that
                                     manage elevation by another
                                     mechanism (e.g. JEA endpoints,
                                     scheduled tasks).
        :param output_encoding: The encoding of the child's stdout /
                                stderr and of the ``stdin`` payload.
                                ``None`` (the default) uses
                                :func:`locale.getpreferredencoding`,
                                i.e. the ANSI code page on Windows.
                                Console programs such as
                                ``powershell.exe`` usually write
                                redirected output in the OEM code
                                page; set ``"oem"`` (or ``"utf-8"``
                                when the scripts switch the console
                                to UTF-8) to match.
        :param decode_errors: How bytes that are not valid in
                              ``output_encoding`` are handled.  The
                              default ``"surrogateescape"`` keeps
                              them (reversibly) and never raises;
                              ``"replace"`` substitutes U+FFFD;
                              ``"strict"`` raises
                              :class:`UnicodeDecodeError`.
    """

    dry_run: bool = False
    merge_env_with_process: bool = True
    suppress_console_window: bool = True
    skip_elevation_check: bool = False
    output_encoding: Optional[str] = None
    decode_errors: str = "surrogateescape"


class WindowsLocalCommandRunner:
    """
        ``ICommandRunner`` implementation that runs commands locally
        via :func:`subprocess.run` (:class:`subprocess.Popen` with
        ``stream_output=True``).  Declares every foundations runner
        capability; see :attr:`capabilities`.
    """

    def __init__(
        self,
        config: Optional[WindowsLocalRunnerConfig] = None,
    ) -> None:
        """
            :param config: Runner configuration.  Defaults are used
                           when ``None`` is supplied.
        """
        if config is None:
            config = WindowsLocalRunnerConfig()

        self._config: WindowsLocalRunnerConfig = config
        self._aspects: list["IWindowsExecutionAspect"] = []
        self._metrics: WindowsSshReliabilityMetrics = WindowsSshReliabilityMetrics()
        self._is_elevated: bool = self._detect_elevation()
        return

    @property
    def config(self) -> WindowsLocalRunnerConfig:
        """
            The active :class:`WindowsLocalRunnerConfig`.
        """
        return self._config

    @property
    def capabilities(self) -> RunnerCapabilities:
        """
            The optional foundations runner features this runner
            delivers: ``private_stdin``, ``binary_stdin``,
            ``streaming_output`` and ``secret_args`` (see the module
            docstring).  Read it with
            :func:`ccai.interfaces.icommandrunner.runner_capabilities`.
        """
        return _LOCAL_RUNNER_CAPABILITIES

    @property
    def is_elevated(self) -> bool:
        """
            True when the host process is running with an
            Administrator (UAC-elevated) token, False otherwise.

            Cached at construction time.
        """
        return self._is_elevated

    @property
    def aspects(self) -> list["IWindowsExecutionAspect"]:
        """
            Snapshot of registered aspects in registration order.
        """
        rtnval = list(self._aspects)
        return rtnval

    def add_aspect(self, aspect: "IWindowsExecutionAspect") -> None:
        """
            Register an aspect to participate in subsequent
            executions.
        """
        self._aspects.append(aspect)
        return

    def remove_aspect(self, aspect: "IWindowsExecutionAspect") -> None:
        """
            Unregister a previously registered aspect.  Silent when
            the aspect was not registered.
        """
        if aspect in self._aspects:
            self._aspects.remove(aspect)
        return

    def get_metrics(self) -> Optional[WindowsSshReliabilityMetrics]:
        """
            Return the accumulated execution metrics for this runner.
        """
        return self._metrics

    def reset_metrics(self) -> None:
        """
            Reset all execution counters.
        """
        self._metrics = WindowsSshReliabilityMetrics()
        return

    def run(
        self,
        args: list[str],
        *,
        elevated: bool = False,
        cwd: Optional[str] = None,
        env: Optional[dict[str, str]] = None,
        stdin: Optional[Union[str, bytes]] = None,
        timeout: Optional[float] = None,
        on_output: Optional[Callable[[str], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
        capture_output: bool = True,
        capture_bytes: bool = False,
        stream_output: bool = False,
    ) -> WindowsRunResult:
        """
            Execute a single command locally.

            :param args: Argument vector for the command.  Pass
                         through verbatim; the runner does NOT
                         auto-wrap shell-script strings or prepend
                         any privilege command.  Elements may be
                         :class:`ccai.interfaces.icommandrunner.SecretArg`:
                         the child receives the real value, and the
                         result's ``command`` holds
                         :func:`ccai.interfaces.icommandrunner.redact_argv`
                         of the argv.
            :param elevated: When True, the runner verifies that the
                             host process holds an Administrator
                             token.  If not, the call returns a typed
                             failure :class:`WindowsRunResult`
                             without spawning a subprocess.
            :param cwd: Working directory for the command.
            :param env: Environment overrides.  Behaviour controlled
                        by
                        :attr:`WindowsLocalRunnerConfig.merge_env_with_process`.
            :param stdin: Optional stdin payload, written to the
                          child's standard input pipe only (never to
                          argv, the context, the result or a log).
                          ``str`` is encoded with the output encoding
                          (see :meth:`_encode_input`); ``bytes`` is
                          sent unchanged.
            :param timeout: Timeout in seconds; ``None`` means no
                            timeout.
            :param on_output: Callback invoked with the captured
                              stdout (once, after completion; per
                              chunk with ``stream_output=True``).
            :param on_error: Callback invoked with the captured
                             stderr (once, after completion; per
                             chunk with ``stream_output=True``).
            :param capture_output: When False, stdout/stderr are
                                   inherited from the parent process
                                   and the callbacks receive nothing
                                   (``stream_output`` and
                                   ``capture_bytes`` then have no
                                   effect).
            :param capture_bytes: When True, the result's
                                  ``stdout_bytes`` holds the raw
                                  stdout bytes; ``stdout`` is still
                                  the decoded text.
            :param stream_output: When True, ``on_output`` /
                                  ``on_error`` receive decoded text
                                  chunks as the child writes them.
                                  The result still holds the complete
                                  output, and ``timeout`` still stops
                                  the child.

            :returns: A :class:`WindowsRunResult`.
        """
        context = WindowsExecutionContext(
            args=list(args),
            elevated=elevated,
            cwd=cwd,
            env=env,
            timeout=timeout,
            transport="local",
            dry_run=self._config.dry_run,
        )

        self._apply_before_aspects(context=context)

        if context.dry_run is True:
            dry_result = WindowsRunResult(
                exit_code=0,
                stdout="",
                stderr="",
                command=redact_argv(context.args),
                dry_run=True,
                transport="local",
            )
            final_dry = self._apply_after_aspects(context=context, result=dry_result)
            return final_dry

        if context.elevated is True:
            elevation_required = True
        else:
            elevation_required = False

        if elevation_required is True and self._config.skip_elevation_check is False:
            if self._is_elevated is False:
                blocked_result = WindowsRunResult(
                    exit_code=-1,
                    stdout="",
                    stderr=_ELEVATION_BLOCKED_MESSAGE,
                    command=redact_argv(context.args),
                    transport="local",
                    elevation_blocked=True,
                )
                self._update_metrics(result=blocked_result)
                final_blocked = self._apply_after_aspects(
                    context=context,
                    result=blocked_result,
                )
                return final_blocked

        invocation_args = list(context.args)
        invocation_env = self._compose_env(env=context.env)

        start_monotonic = time.monotonic()
        invocation_result = self._invoke_subprocess(
            args=invocation_args,
            cwd=context.cwd,
            env=invocation_env,
            timeout=context.timeout,
            capture_output=capture_output,
            on_output=on_output,
            on_error=on_error,
            stdin=stdin,
            capture_bytes=capture_bytes,
            stream_output=stream_output,
        )
        end_monotonic = time.monotonic()

        invocation_result.duration_ms = (end_monotonic - start_monotonic) * 1000.0
        self._update_metrics(result=invocation_result)
        final_result = self._apply_after_aspects(
            context=context,
            result=invocation_result,
        )
        return final_result

    def _detect_elevation(self) -> bool:
        """
            Detect whether the host process holds an Administrator
            token.

            On Windows, calls
            ``ctypes.windll.shell32.IsUserAnAdmin()``.  On any other
            platform (or when the underlying call fails for any
            reason), returns False so that tests can run on
            non-Windows hosts and an unprivileged process never
            mistakenly believes it is elevated.

            :returns: True when the host is Windows AND the process
                      holds an Administrator token; False otherwise.
        """
        if platform.system() != "Windows":
            return False

        try:
            shell32 = ctypes.windll.shell32  # type: ignore[attr-defined]
            is_admin_int = shell32.IsUserAnAdmin()
        except Exception as ex:
            LOGGER.warning(
                "WindowsLocalCommandRunner: elevation probe failed: %s", ex,
            )
            return False

        rtnval = bool(is_admin_int)
        return rtnval

    def _compose_env(
        self,
        *,
        env: Optional[dict[str, str]],
    ) -> Optional[dict[str, str]]:
        """
            Compose the environment dict that will be handed to
            :func:`subprocess.run`.

            :param env: Caller-supplied env overrides.

            :returns: ``None`` when ``env`` is ``None`` (subprocess
                      inherits the parent env), or a dict assembled
                      per the runner's merge policy.
        """
        if env is None:
            return None

        if self._config.merge_env_with_process is True:
            merged_env = dict(os.environ)
            merged_env.update(env)
            return merged_env

        replacement_env = dict(env)
        return replacement_env

    def _update_metrics(self, *, result: WindowsRunResult) -> None:
        """
            Update the cumulative metrics based on a single subprocess
            invocation outcome.
        """
        if result.exit_code == 0 and result.timed_out is False:
            self._metrics.success_count = self._metrics.success_count + 1
        else:
            self._metrics.failure_count = self._metrics.failure_count + 1

        if result.timed_out is True:
            self._metrics.timeout_count = self._metrics.timeout_count + 1

        if result.elevation_blocked is True:
            self._metrics.elevation_block_count = (
                self._metrics.elevation_block_count + 1
            )

        if len(result.stderr) > 0 and result.exit_code != 0:
            self._metrics.last_error = result.stderr

        if result.duration_ms is not None:
            self._metrics.total_duration_ms = (
                self._metrics.total_duration_ms + result.duration_ms
            )
            if self._metrics.min_duration_ms is None:
                self._metrics.min_duration_ms = result.duration_ms
            elif result.duration_ms < self._metrics.min_duration_ms:
                self._metrics.min_duration_ms = result.duration_ms
            if self._metrics.max_duration_ms is None:
                self._metrics.max_duration_ms = result.duration_ms
            elif result.duration_ms > self._metrics.max_duration_ms:
                self._metrics.max_duration_ms = result.duration_ms
            total_count = self._metrics.success_count + self._metrics.failure_count
            if total_count > 0:
                self._metrics.avg_duration_ms = (
                    self._metrics.total_duration_ms / total_count
                )
        return

    def _apply_before_aspects(
        self,
        *,
        context: WindowsExecutionContext,
    ) -> None:
        """
            Invoke ``before_execute`` on every enabled aspect in
            registration order.
        """
        for aspect in self._aspects:
            if aspect.enabled is True:
                aspect.before_execute(context)
        return

    def _apply_after_aspects(
        self,
        *,
        context: WindowsExecutionContext,
        result: WindowsRunResult,
    ) -> WindowsRunResult:
        """
            Invoke ``after_execute`` on every enabled aspect in
            reverse registration order, threading the result through
            each.
        """
        current = result
        for aspect in reversed(self._aspects):
            if aspect.enabled is True:
                current = aspect.after_execute(context, current)
        return current

    def _resolve_creation_flags(self) -> int:
        """
            Compute the ``creationflags`` value for
            :func:`subprocess.run` based on the runner's configuration
            and host platform.

            :returns: The combined creationflags integer.  Always
                      zero on non-Windows hosts.
        """
        if platform.system() != "Windows":
            return 0
        if self._config.suppress_console_window is False:
            return 0
        no_window_flag = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        rtnval = no_window_flag
        return rtnval

    def _resolve_output_encoding(self) -> str:
        """
            Return the encoding used for the child's output and input.

            :returns: ``config.output_encoding`` when set, otherwise
                      the locale's preferred encoding.
        """
        configured = self._config.output_encoding
        if configured is not None and len(configured) > 0:
            rtnval = configured
            return rtnval
        rtnval = locale.getpreferredencoding(False)
        return rtnval

    def _decode_output(self, *, data) -> str:
        """
            Decode captured child output.

            Line endings are normalised to LF (CRLF and a lone CR
            become LF), which is what the text mode of
            :func:`subprocess.run` did before.

            :param data: The captured ``bytes`` (text is returned
                         unchanged).

            :returns: The decoded text.
        """
        if isinstance(data, str):
            rtnval = data
            return rtnval
        decoded = bytes(data).decode(
            self._resolve_output_encoding(),
            errors=self._config.decode_errors,
        )
        rtnval = decoded.replace("\r\n", "\n").replace("\r", "\n")
        return rtnval

    def _encode_input(self, *, text: str) -> bytes:
        """
            Encode a ``stdin`` payload with the output encoding.

            LF is written as :data:`os.linesep`, as the text mode
            of :func:`subprocess.run` did before.  A character
            the encoding cannot represent raises
            :class:`UnicodeEncodeError` (as before) unless
            ``decode_errors`` is ``"replace"``: a payload may be a
            secret, and a silently altered secret is worse than an
            error.  Text that was decoded with ``"surrogateescape"``
            round-trips.

            The raised :class:`UnicodeEncodeError` keeps the encoding,
            positions and reason but not the payload: its ``object``
            is empty and its message names no character, so a logged
            or reported error never shows any of the (possibly
            secret) stdin content.

            :param text: The payload.

            :returns: The encoded payload.

            :raises UnicodeEncodeError: When the payload holds a
                                        character the encoding
                                        cannot represent.
        """
        payload = text
        if os.linesep != "\n":
            payload = payload.replace("\n", os.linesep)

        masked_error: Optional[UnicodeEncodeError] = None
        try:
            rtnval = payload.encode(
                self._resolve_output_encoding(),
                errors=self._config.decode_errors,
            )
        except UnicodeEncodeError as uee:
            masked_error = UnicodeEncodeError(
                uee.encoding, "", uee.start, uee.end, uee.reason,
            )

        if masked_error is not None:
            # Raised outside the ``except`` block so the original
            # exception (whose ``object`` is the whole payload) is
            # not chained as ``__context__``.
            raise masked_error

        return rtnval

    def _prepare_stdin(
        self,
        *,
        stdin: Optional[Union[str, bytes]],
    ) -> Optional[bytes]:
        """
            Turn the caller's ``stdin`` into the bytes for the child.

            :param stdin: ``None``, text (encoded with
                          :meth:`_encode_input`, unchanged from
                          before) or bytes (sent unchanged).

            :returns: The payload bytes, or ``None`` for no stdin.
        """
        if stdin is None:
            return None
        if isinstance(stdin, (bytes, bytearray, memoryview)):
            rtnval = bytes(stdin)
            return rtnval
        rtnval = self._encode_input(text=stdin)
        return rtnval

    def _raw_output(self, *, data) -> bytes:
        """
            Return captured child output as raw bytes for
            ``stdout_bytes``.

            :param data: The captured ``bytes``, ``None`` (nothing
                         captured) or text (only from a substituted
                         :func:`subprocess.run`), which is encoded with
                         the output encoding.

            :returns: The raw output; ``b""`` for ``None``.
        """
        if data is None:
            rtnval = b""
            return rtnval
        if isinstance(data, str):
            rtnval = data.encode(
                self._resolve_output_encoding(),
                errors=self._config.decode_errors,
            )
            return rtnval
        rtnval = bytes(data)
        return rtnval

    def _missing_executable_result(
        self,
        *,
        args: list[str],
        error: FileNotFoundError,
    ) -> WindowsRunResult:
        """
            Map a missing executable to an exit-code-127 result.

            ``str(error)`` names the executable through ``repr()``
            (POSIX) or not at all (Windows), so a
            :class:`ccai.interfaces.icommandrunner.SecretArg` first
            element shows as its masked repr.

            :param args: The argv that was run.
            :param error: The error raised by :mod:`subprocess`.

            :returns: The failed :class:`WindowsRunResult`.
        """
        missing_result = WindowsRunResult(
            exit_code=127,
            stdout="",
            stderr=str(error),
            command=redact_argv(args),
            transport="local",
        )
        return missing_result

    def _invoke_subprocess(
        self,
        *,
        args: list[str],
        cwd: Optional[str],
        env: Optional[dict[str, str]],
        timeout: Optional[float],
        capture_output: bool,
        on_output: Optional[Callable[[str], None]],
        on_error: Optional[Callable[[str], None]],
        stdin: Optional[Union[str, bytes]],
        capture_bytes: bool = False,
        stream_output: bool = False,
    ) -> WindowsRunResult:
        """
            Invoke :func:`subprocess.run` (or, with ``stream_output``
            and ``capture_output``, :meth:`_invoke_streaming`) and map
            the outcome to a :class:`WindowsRunResult`.
        """
        creation_flags = self._resolve_creation_flags()

        # The child is run in BYTES mode and its output is decoded
        # here.  ``text=True`` would decode with the locale encoding
        # and ``errors="strict"``, so one byte outside that code page
        # (a localised message, a non-ASCII account name) would raise
        # UnicodeDecodeError out of ``run``.
        stdin_bytes = self._prepare_stdin(stdin=stdin)

        if stream_output is True and capture_output is True:
            streamed_result = self._invoke_streaming(
                args=args,
                cwd=cwd,
                env=env,
                timeout=timeout,
                on_output=on_output,
                on_error=on_error,
                stdin_bytes=stdin_bytes,
                capture_bytes=capture_bytes,
                creation_flags=creation_flags,
            )
            return streamed_result

        try:
            proc = subprocess.run(
                args,
                cwd=cwd,
                env=env,
                timeout=timeout,
                capture_output=capture_output,
                input=stdin_bytes,
                creationflags=creation_flags,
            )
        except subprocess.TimeoutExpired as te:
            partial_stdout: str = ""
            partial_stderr: str = _TIMED_OUT_MESSAGE
            if te.stdout is not None:
                partial_stdout = self._decode_output(data=te.stdout)
            if te.stderr is not None:
                partial_stderr = self._decode_output(data=te.stderr)

            timeout_result = WindowsRunResult(
                exit_code=-1,
                stdout=partial_stdout,
                stderr=partial_stderr,
                command=redact_argv(args),
                timed_out=True,
                transport="local",
            )
            if capture_bytes is True and capture_output is True:
                timeout_result.stdout_bytes = self._raw_output(data=te.stdout)
            return timeout_result
        except FileNotFoundError as fnf:
            missing_result = self._missing_executable_result(
                args=args, error=fnf,
            )
            return missing_result

        stdout_text = ""
        stderr_text = ""
        if proc.stdout is not None:
            stdout_text = self._decode_output(data=proc.stdout)
        if proc.stderr is not None:
            stderr_text = self._decode_output(data=proc.stderr)

        if on_output is not None and len(stdout_text) > 0:
            on_output(stdout_text)
        if on_error is not None and len(stderr_text) > 0:
            on_error(stderr_text)

        subprocess_result = WindowsRunResult(
            exit_code=proc.returncode,
            stdout=stdout_text,
            stderr=stderr_text,
            command=redact_argv(args),
            transport="local",
        )
        if capture_bytes is True and capture_output is True:
            subprocess_result.stdout_bytes = self._raw_output(data=proc.stdout)
        return subprocess_result

    def _invoke_streaming(
        self,
        *,
        args: list[str],
        cwd: Optional[str],
        env: Optional[dict[str, str]],
        timeout: Optional[float],
        on_output: Optional[Callable[[str], None]],
        on_error: Optional[Callable[[str], None]],
        stdin_bytes: Optional[bytes],
        capture_bytes: bool,
        creation_flags: int,
    ) -> WindowsRunResult:
        """
            Run the child with :class:`subprocess.Popen` and pass its
            output to the callbacks as it arrives
            (``stream_output=True``).

            Two daemon reader threads put raw chunks on a queue (and a
            writer thread feeds ``stdin_bytes``, so a large payload
            cannot deadlock against a full output pipe).  The calling
            thread takes the chunks off the queue and calls
            ``on_output`` / ``on_error``, so the callbacks are never
            called concurrently and never from another thread.  The
            result is built from every byte received, decoded exactly
            as the non-streaming path decodes it.

            ``timeout`` covers the whole run, as with
            :func:`subprocess.run`: when it expires (or a callback
            raises), the child is killed, waited for, and the helper
            threads are joined (each for at most
            ``_STREAM_JOIN_GRACE_SECONDS``, in case a grandchild keeps
            a pipe open).  A timed-out result has ``exit_code=-1``,
            ``timed_out=True``, the partial stdout, and the partial
            stderr or ``"Command timed out"`` when there was none.
        """
        stdin_pipe: Optional[int] = None
        if stdin_bytes is not None:
            stdin_pipe = subprocess.PIPE

        try:
            proc = subprocess.Popen(
                args,
                cwd=cwd,
                env=env,
                stdin=stdin_pipe,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                creationflags=creation_flags,
            )
        except FileNotFoundError as fnf:
            missing_result = self._missing_executable_result(
                args=args, error=fnf,
            )
            return missing_result

        encoding = self._resolve_output_encoding()
        errors = self._config.decode_errors
        states = {
            "stdout": _StreamState(
                callback=on_output, encoding=encoding, errors=errors,
            ),
            "stderr": _StreamState(
                callback=on_error, encoding=encoding, errors=errors,
            ),
        }

        chunk_queue: queue.Queue = queue.Queue()
        # (thread, the pipe it owns) pairs.
        helpers: list[tuple[threading.Thread, Any]] = []
        for stream_name, stream in (("stdout", proc.stdout), ("stderr", proc.stderr)):
            reader = threading.Thread(
                target=_pump_stream,
                args=(stream, stream_name, chunk_queue),
                name="{}-{}".format(_STREAM_THREAD_NAME_PREFIX, stream_name),
                daemon=True,
            )
            helpers.append((reader, stream))
        if stdin_bytes is not None:
            writer = threading.Thread(
                target=_feed_stdin,
                args=(proc.stdin, stdin_bytes),
                name="{}-stdin".format(_STREAM_THREAD_NAME_PREFIX),
                daemon=True,
            )
            helpers.append((writer, proc.stdin))
        for helper, _ in helpers:
            helper.start()

        deadline: Optional[float] = None
        if timeout is not None:
            deadline = time.monotonic() + timeout

        timed_out = False
        finished_normally = False
        try:
            open_streams = 2
            while open_streams > 0:
                wait_seconds = self._seconds_left(deadline=deadline)
                if wait_seconds is not None and wait_seconds <= 0.0:
                    timed_out = True
                    break
                try:
                    stream_name, chunk = chunk_queue.get(timeout=wait_seconds)
                except queue.Empty:
                    timed_out = True
                    break
                if chunk is None:
                    open_streams = open_streams - 1
                states[stream_name].feed(chunk)

            if timed_out is False:
                try:
                    proc.wait(timeout=self._seconds_left(deadline=deadline))
                except subprocess.TimeoutExpired:
                    timed_out = True
            finished_normally = True
        finally:
            if finished_normally is False or timed_out is True:
                proc.kill()
            proc.wait()
            for helper, pipe in helpers:
                helper.join(_STREAM_JOIN_GRACE_SECONDS)
                # A pipe is closed only once its thread is done with it.
                if helper.is_alive() is False:
                    pipe.close()

        if timed_out is True:
            # Hand over what the readers got before they stopped.
            while True:
                try:
                    stream_name, chunk = chunk_queue.get_nowait()
                except queue.Empty:
                    break
                states[stream_name].feed(chunk)
            for state in states.values():
                state.feed(None)

        stdout_raw = states["stdout"].raw()
        stderr_raw = states["stderr"].raw()

        if timed_out is True:
            partial_stdout = ""
            partial_stderr = _TIMED_OUT_MESSAGE
            if len(stdout_raw) > 0:
                partial_stdout = self._decode_output(data=stdout_raw)
            if len(stderr_raw) > 0:
                partial_stderr = self._decode_output(data=stderr_raw)
            streamed_result = WindowsRunResult(
                exit_code=-1,
                stdout=partial_stdout,
                stderr=partial_stderr,
                command=redact_argv(args),
                timed_out=True,
                transport="local",
            )
        else:
            streamed_result = WindowsRunResult(
                exit_code=proc.returncode,
                stdout=self._decode_output(data=stdout_raw),
                stderr=self._decode_output(data=stderr_raw),
                command=redact_argv(args),
                transport="local",
            )

        if capture_bytes is True:
            streamed_result.stdout_bytes = stdout_raw
        return streamed_result

    def _seconds_left(self, *, deadline: Optional[float]) -> Optional[float]:
        """
            :param deadline: A :func:`time.monotonic` deadline, or
                             ``None`` for no timeout.

            :returns: The seconds until ``deadline`` (zero or less
                      once it has passed), or ``None`` for no
                      deadline.
        """
        if deadline is None:
            return None
        rtnval = deadline - time.monotonic()
        return rtnval
