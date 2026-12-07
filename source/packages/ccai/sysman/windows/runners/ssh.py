"""
    SSH command runner for Windows (W12 P3).

    :class:`WindowsSshCommandRunner` adapts codecraftai-interop's
    ``SshAgent`` to the ``ICommandRunner`` protocol, for Windows hosts that
    run an OpenSSH server.  The SshAgent provides the transport (``"native"``,
    or ``"paramiko"`` with interop 1.x), credential
    handling and host key verification; this module contributes:

    - argv semantics of :class:`WindowsLocalCommandRunner`: the program is
      started directly (no shell) with its arguments quoted by the Microsoft
      C runtime rules, whatever the account's default shell is, through a
      PowerShell runner script (:mod:`ccai.sysman.common.sshpowershellcommand`);
    - a fixed exec command (PowerShell with a short bootstrap): the script,
      the :class:`SecretArg` values and the stdin payload all travel on the
      exec channel, so the command line SshAgent logs holds nothing of the
      argv, and cmd.exe's line limit never applies;
    - ``bytes`` and text stdin delivered exactly; without stdin the program
      gets end-of-file at once;
    - ``elevated=True`` checked on the target: the command runs only with an
      Administrator token, otherwise the result is ``elevation_blocked``, as
      the local runner reports it (an SSH logon cannot raise its token);
    - raw stdout for ``capture_bytes`` (the program writes straight to the
      channel), and ``output_encoding`` for programs that write in a code
      page other than UTF-8;
    - reliability metrics and the execution-aspect chain, matching
      :class:`WindowsLocalCommandRunner`.

    The agent is built on the first non-dry-run :meth:`run` (or passed in
    the configuration), so constructing a runner never opens a connection.
"""

import socket
import time

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Callable, Optional, Union

from ccai.errors.exceptions import ConfigurationError, SemanticError
from ccai.interfaces.icommandrunner import RunnerCapabilities, SecretArg

from ccai.sysman.common.sshpowershellcommand import (
    DEFAULT_POWERSHELL_PATH,
    is_elevation_refusal,
    powershell_channel_stdin,
    powershell_command_line,
    powershell_runner_script,
)
from ccai.sysman.common.sshrunnersupport import (
    LOSSLESS_DECODE_ERRORS,
    SSH_STREAMING_RUNNER_CAPABILITIES,
    OutputStreamRelay,
    classify_ssh_error,
    lossless_output_bytes,
    run_aspects,
)

from ccai.sysman.windows.runners.models import (
    WindowsExecutionContext,
    WindowsRunResult,
    WindowsSshErrorType,
    WindowsSshReliabilityMetrics,
)


if TYPE_CHECKING:
    from ccai.sysman.windows.runners.aspects.base import IWindowsExecutionAspect


__all__ = [
    "WINDOWS_SSH_RUNNER_CAPABILITIES",
    "WindowsSshCommandRunner",
    "WindowsSshRunnerConfig",
]


#: The optional foundations runner features the Windows SSH runner delivers.
WINDOWS_SSH_RUNNER_CAPABILITIES = SSH_STREAMING_RUNNER_CAPABILITIES

# The message of an elevation-blocked result (the local runner's wording,
# adapted to a remote token).
_ELEVATION_BLOCKED_MESSAGE = (
    "The SSH logon token on the target is not elevated; cannot satisfy "
    "elevated=True. Log on with an Administrator account."
)


def _import_ssh_deps() -> tuple:
    """
        Imports codecraftai-interop's SshAgent and AspectsCmd and
        codecraftai-credentials' SshCredential (both are dependencies of
        this package) when the first SSH command runs.

        :returns: ``(SshAgent, AspectsCmd, SshCredential)``.
    """
    from ccai.interop.aspects import AspectsCmd
    from ccai.interop.protocols.ssh.sshagent import SshAgent
    from ccai.credentials.sshcredential import SshCredential

    rtnval = (SshAgent, AspectsCmd, SshCredential)
    return rtnval


@dataclass
class WindowsSshRunnerConfig:
    """
        Configuration for :class:`WindowsSshCommandRunner`.

        Pass either a ready ``agent`` (an interop ``SshAgent`` or an object
        with its ``run_cmd``), or the fields to build one: ``host`` and
        ``username`` (or a ``credential``).  When ``agent`` is given, the
        host, credential and connection fields are not used.

        :param host: Target host.
        :param username: SSH username (when no ``credential`` is given).
        :param port: TCP port for SSH.
        :param password: Password (optional).
        :param key_filename: Path to a private key file (optional).
        :param agent: A pre-built agent.
        :param dry_run: When True, ``run`` returns a synthetic success and
                        nothing is sent.
        :param default_timeout: Completion timeout in seconds when the
                                caller gives none.
        :param credential: A pre-built ``SshCredential`` (optional).
        :param credential_identifier: The identifier of the credential built
                                      from ``username``/``password``/
                                      ``key_filename``.
        :param aspects: The ``AspectsCmd`` the per-run aspects start from
                        (retry pattern, connection timeouts); every exit
                        status is accepted and the timeout is the run's.
        :param backend: The interop SSH backend: ``"native"``, or
                        ``"paramiko"`` with interop 1.x (interop 2.0 removed
                        it); None lets interop decide (the credential's
                        ``ssh_backend``, ``CCAI_SSH_BACKEND``, then the
                        default: ``"native"`` since interop 1.10.0).
        :param known_hosts_path: A known_hosts file loaded in addition to the
                                 system one.
        :param verify_host_keys: True (the default) rejects unknown host
                                 keys; False accepts them (explicit opt-out
                                 for ephemeral lab hosts, no protection
                                 against a man in the middle).
        :param powershell_path: The PowerShell executable on the target
                                (``powershell.exe``, ``pwsh`` or a full path).
        :param skip_elevation_check: When True, ``elevated=True`` is not
                                     checked on the target (for endpoints that
                                     manage elevation another way, such as
                                     JEA), as the local runner's option.
        :param output_encoding: The encoding the target's programs write and a
                                text ``stdin`` is sent in; None (the default)
                                is UTF-8.  Console programs often write the
                                OEM code page (for example ``"cp437"`` or
                                ``"cp850"``).  ``stdout_bytes`` is always
                                the raw output.
    """

    host: Optional[str] = None
    username: Optional[str] = None
    port: int = 22
    password: Optional[str] = None
    key_filename: Optional[str] = None
    agent: Optional[Any] = None
    dry_run: bool = False
    default_timeout: float = 60.0
    credential: Optional[Any] = None
    credential_identifier: str = "sshrunner"
    aspects: Optional[Any] = None
    backend: Optional[str] = None
    known_hosts_path: Optional[str] = None
    verify_host_keys: bool = True
    powershell_path: str = DEFAULT_POWERSHELL_PATH
    skip_elevation_check: bool = False
    output_encoding: Optional[str] = None


class WindowsSshCommandRunner:
    """
        :class:`ICommandRunner` implementation for Windows hosts over SSH
        (OpenSSH server), through interop's ``SshAgent``.

        Declares ``private_stdin``, ``binary_stdin``, ``secret_args`` and
        ``streaming_output`` (see :attr:`capabilities`): with
        ``stream_output=True`` the ``on_output``/``on_error`` callbacks get
        the output while the command runs (interop 2.1.0); without it they
        get it once, after the command.
    """

    def __init__(self, config: WindowsSshRunnerConfig) -> None:
        """
            :param config: SSH runner configuration.
        """
        self._config: WindowsSshRunnerConfig = config
        self._aspects: list["IWindowsExecutionAspect"] = []
        self._metrics: WindowsSshReliabilityMetrics = WindowsSshReliabilityMetrics()
        self._agent: Any = config.agent
        self._aspects_cmd_cls: Any = None
        return

    @property
    def config(self) -> WindowsSshRunnerConfig:
        """
            The active :class:`WindowsSshRunnerConfig`.
        """
        return self._config

    @property
    def capabilities(self) -> RunnerCapabilities:
        """
            The optional foundations runner features this runner delivers;
            read it with :func:`ccai.interfaces.icommandrunner.runner_capabilities`.
        """
        return WINDOWS_SSH_RUNNER_CAPABILITIES

    @property
    def agent(self) -> Any:
        """
            The agent: the configured one, the one built by the first run, or
            ``None`` before that.
        """
        return self._agent

    @property
    def aspects(self) -> list["IWindowsExecutionAspect"]:
        """
            Snapshot of registered aspects.
        """
        rtnval = list(self._aspects)
        return rtnval

    def add_aspect(self, aspect: "IWindowsExecutionAspect") -> None:
        """
            Register an aspect for subsequent executions.
        """
        self._aspects.append(aspect)
        return

    def remove_aspect(self, aspect: "IWindowsExecutionAspect") -> None:
        """
            Unregister a previously registered aspect.
        """
        if aspect in self._aspects:
            self._aspects.remove(aspect)
        return

    def get_metrics(self) -> Optional[WindowsSshReliabilityMetrics]:
        """
            Return the reliability metrics.
        """
        return self._metrics

    def reset_metrics(self) -> None:
        """
            Reset the reliability counters.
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
        stdin: Union[str, bytes, None] = None,
        timeout: Optional[float] = None,
        on_output: Optional[Callable[[str], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
        capture_output: bool = True,
        capture_bytes: bool = False,
        stream_output: bool = False,
    ) -> WindowsRunResult:
        """
            Execute a command on the remote host.

            :param args: The argv; ``args[0]`` is the program (found as
                         CreateProcess finds it).  :class:`SecretArg` elements
                         are sent on the channel, their values never reach a
                         command line SshAgent logs.
            :param elevated: Require an Administrator token on the target:
                             without one the program is not started and the
                             result has ``elevation_blocked`` set.
            :param cwd: Remote working directory.
            :param env: Variables merged into the target's environment for
                        the program.
            :param stdin: Payload for the program's standard input, sent on
                          the exec channel, or None (end-of-file at once).
                          Text is encoded with ``output_encoding``.
            :param timeout: Completion timeout in seconds; the configuration's
                            ``default_timeout`` when None.
            :param on_output: Called with the stdout text: once with the whole
                              output after the command, or, with
                              ``stream_output=True``, with each chunk while
                              the command runs.
            :param on_error: The same for the stderr text.
            :param capture_output: Kept for the ``ICommandRunner`` signature;
                                   output is always captured.
            :param capture_bytes: When True, :attr:`WindowsRunResult.stdout_bytes`
                                  holds the raw standard output.

            :param stream_output: When True (``streaming_output``), the
                                  callbacks get the output while the
                                  command runs (interop 2.1.0
                                  ``run_cmd(on_output=, on_error=)``).  An
                                  exception a callback raises stops the
                                  command and propagates.

            :returns: The result; a transport failure is a result with exit
                      code -1 (``timed_out`` for a timeout), not an exception.

            :raises SemanticError: For a misuse, such as an empty ``args`` or an
                                   ``env`` name holding ``=``.
            :raises ConfigurationError: When the agent cannot be built (for
                                        example an unknown ``backend``).
        """
        context = WindowsExecutionContext(
            args=list(args),
            elevated=elevated,
            cwd=cwd,
            env=env,
            timeout=timeout,
            transport="ssh",
            dry_run=self._config.dry_run,
        )

        self._apply_before_aspects(context=context)

        if context.dry_run is True:
            dry_result = WindowsRunResult(
                exit_code=0,
                stdout="",
                stderr="",
                command=list(context.args),
                dry_run=True,
                transport="ssh",
                stdout_bytes=b"" if capture_bytes else None,
            )
            final_dry = self._apply_after_aspects(
                context=context,
                result=dry_result,
            )
            return final_dry

        secret_values = [arg for arg in context.args if isinstance(arg, SecretArg)]

        # The exec command is fixed; the runner script, the SecretArg values
        # and the payload travel on the channel.
        script = powershell_runner_script(
            args=context.args,
            env=context.env,
            cwd=context.cwd,
            elevated=context.elevated,
            check_elevation=not self._config.skip_elevation_check,
            has_stdin=stdin is not None,
        )
        channel_text = powershell_channel_stdin(
            script=script,
            secret_values=secret_values,
            stdin=stdin,
            stdin_encoding=self._output_encoding(),
        )
        command_line = powershell_command_line(powershell_path=self._config.powershell_path)

        self._ensure_agent()
        aspects_cmd = self._aspects_for_run(timeout=context.timeout)

        run_kwargs: dict = {"aspects": aspects_cmd, "stdin": channel_text}

        result = self._dispatch_remote(
            context=context,
            command_line=command_line,
            run_kwargs=run_kwargs,
            on_output=on_output,
            on_error=on_error,
            capture_bytes=capture_bytes,
            stream_output=stream_output,
        )

        final_result = self._apply_after_aspects(
            context=context,
            result=result,
        )
        return final_result

    def _dispatch_remote(
        self,
        *,
        context: WindowsExecutionContext,
        command_line: str,
        run_kwargs: dict,
        on_output: Optional[Callable[[str], None]],
        on_error: Optional[Callable[[str], None]],
        capture_bytes: bool,
        stream_output: bool,
    ) -> WindowsRunResult:
        """
            Runs the command line through the agent and turns the outcome
            (or a transport failure) into a result, updating the metrics.
        """
        # stream_output: the callbacks get the chunks while the command runs.
        relay = None
        if stream_output is True:
            relay = OutputStreamRelay(on_output, on_error, output_encoding=self._config.output_encoding)
            run_kwargs = dict(run_kwargs, **relay.run_cmd_kwargs())

        start_monotonic = time.monotonic()
        error: Optional[BaseException] = None
        timed_out = False
        try:
            status, stdout_text, stderr_text = self._agent.run_cmd(command_line, **run_kwargs)
            if relay is not None:
                relay.finish()
        except (ConfigurationError, SemanticError):
            # A misuse is reported, not turned into a failed command result.
            raise
        except socket.timeout as ste:
            if relay is not None and relay.is_callback_error(ste):
                # The caller's own callback failed: not a transport failure.
                raise
            error = ste
            timed_out = True
            status, stdout_text, stderr_text = -1, "", "Command timed out"
        except TimeoutError as toe:
            if relay is not None and relay.is_callback_error(toe):
                # The caller's own callback failed: not a transport failure.
                raise
            error = toe
            timed_out = True
            status, stdout_text, stderr_text = -1, "", str(toe) or "Command timed out"
        except Exception as ex:
            if relay is not None and relay.is_callback_error(ex):
                # The caller's own callback failed: not a transport failure.
                raise
            error = ex
            status, stdout_text, stderr_text = -1, "", str(ex)
        end_monotonic = time.monotonic()

        stdout_raw_all = lossless_output_bytes(stdout_text)
        stdout_final = self._decode_output(stdout_text)
        stderr_final = self._decode_output(stderr_text)

        elevation_blocked = error is None and is_elevation_refusal(status, stderr_final)
        if elevation_blocked:
            status = -1
            stdout_final = ""
            stdout_raw_all = b""
            stderr_final = _ELEVATION_BLOCKED_MESSAGE

        if relay is None and on_output is not None and len(stdout_final) > 0:
            on_output(stdout_final)
        if relay is None and on_error is not None and len(stderr_final) > 0:
            on_error(stderr_final)

        stdout_raw: Optional[bytes] = None
        if capture_bytes:
            stdout_raw = stdout_raw_all

        result = WindowsRunResult(
            exit_code=status if status is not None else -1,
            stdout=stdout_final,
            stderr=stderr_final,
            command=list(context.args),
            timed_out=timed_out,
            transport="ssh",
            duration_ms=(end_monotonic - start_monotonic) * 1000.0,
            elevation_blocked=elevation_blocked,
            stdout_bytes=stdout_raw,
        )

        self._update_metrics(result=result, error=error)
        return result

    def _output_encoding(self) -> str:
        """
            The encoding of the target's program output and of text stdin.
        """
        rtnval = self._config.output_encoding if self._config.output_encoding is not None else "utf-8"
        return rtnval

    def _decode_output(self, text: Optional[str]) -> str:
        """
            Output as text in :meth:`_output_encoding`.  SshAgent decoded it
            from UTF-8 losslessly, so another encoding is applied to the
            exact bytes; bytes that are not valid in it are kept
            (``surrogateescape``).
        """
        if text is None:
            return ""
        if self._config.output_encoding is None:
            return text
        rtnval = lossless_output_bytes(text).decode(self._config.output_encoding, LOSSLESS_DECODE_ERRORS)
        return rtnval

    def _ensure_agent(self) -> None:
        """
            Builds the ``SshAgent`` on first use when the configuration does
            not carry one.

            :raises ConfigurationError: When neither ``agent`` nor ``host`` (and
                                        ``username`` or ``credential``) is set,
                                        or interop refuses the settings.
        """
        if self._agent is not None and self._aspects_cmd_cls is not None:
            return

        ssh_agent_cls, aspects_cmd_cls, ssh_credential_cls = _import_ssh_deps()
        self._aspects_cmd_cls = aspects_cmd_cls

        if self._agent is not None:
            return

        if self._config.host is None:
            err_msg_lines = ["WindowsSshRunnerConfig needs 'host' when no 'agent' is given."]
            raise ConfigurationError("\n".join(err_msg_lines))

        credential = self._config.credential
        if credential is None:
            if self._config.username is None:
                err_msg_lines = [
                    "WindowsSshRunnerConfig needs 'username' when no 'credential' is given.",
                    "    HOST: {}".format(self._config.host),
                ]
                raise ConfigurationError("\n".join(err_msg_lines))
            credential = ssh_credential_cls(
                identifier=self._config.credential_identifier,
                categories=["ssh"],
                username=self._config.username,
                password=self._config.password,
                keyfile=self._config.key_filename,
                allow_agent=True,
            )

        # Only the settings that differ from SshAgent's defaults are passed.
        agent_kwargs: dict = {"port": self._config.port}
        if self._config.backend is not None:
            agent_kwargs["backend"] = self._config.backend
        if self._config.known_hosts_path is not None:
            agent_kwargs["known_hosts_path"] = self._config.known_hosts_path
        if self._config.verify_host_keys is False:
            agent_kwargs["verify_host_keys"] = False

        self._agent = ssh_agent_cls(
            host=self._config.host,
            primary_credential=credential,
            **agent_kwargs,
        )
        return

    def _aspects_for_run(self, *, timeout: Optional[float]) -> Any:
        """
            The aspects of one run: every exit status accepted, the caller's
            timeout (or ``default_timeout``), lossless output decoding.
        """
        completion_timeout = timeout if timeout is not None else self._config.default_timeout
        rtnval = run_aspects(
            base_aspects=self._config.aspects,
            completion_timeout=completion_timeout,
            aspects_cmd_cls=self._aspects_cmd_cls,
        )
        return rtnval

    def _classify_error(self, error: BaseException) -> WindowsSshErrorType:
        """
            Maps an exception from the agent (either interop backend) to a
            :class:`WindowsSshErrorType`.
        """
        rtnval = WindowsSshErrorType(classify_ssh_error(error))
        return rtnval

    def _update_metrics(
        self,
        *,
        result: WindowsRunResult,
        error: Optional[BaseException],
    ) -> None:
        """
            Update the cumulative metrics with a single execution
            outcome.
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

        if error is not None:
            self._metrics.last_error = str(error)
            self._metrics.last_error_type = self._classify_error(error)
            if not isinstance(error, (socket.timeout, TimeoutError)):
                self._metrics.connection_error_count = (
                    self._metrics.connection_error_count + 1
                )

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
            Invoke ``before_execute`` on every enabled aspect.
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
            Invoke ``after_execute`` in reverse registration order.
        """
        current = result
        for aspect in reversed(self._aspects):
            if aspect.enabled is True:
                current = aspect.after_execute(context, current)
        return current
