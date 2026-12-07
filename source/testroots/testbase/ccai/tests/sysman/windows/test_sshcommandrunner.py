"""
    Tests for :class:`WindowsSshCommandRunner` (W12 P3): the SSH runner for
    Windows targets over codecraftai-interop's SshAgent.

    The first part drives the runner with a recording fake agent.  The
    end-to-end part runs real programs through codecraftai-protocol-ssh's
    embedded server on 127.0.0.1 with interop's SshAgent, on both SSH
    backends the installed interop offers ("paramiko" and "native" in 1.x, "native" since 2.0).  The server runs exec requests as
    an SSH server on that platform does: ``cmd.exe /c`` with Windows
    PowerShell on Windows, ``<login shell> -c`` with ``pwsh`` elsewhere
    (installed on the GitHub Linux and macOS runners).  Without PowerShell
    the end-to-end tests are skipped.
"""

import ast
import base64
import ctypes
import os
import shutil
import socket
import sys

from dataclasses import dataclass, field
from typing import Any, Optional
from unittest import mock

from ccai import testbase

from ccai.errors.exceptions import ConfigurationError, SemanticError, SkipError
from ccai.interfaces.icommandrunner import SecretArg, runner_capabilities

from ccai.sysman.common.sshpowershellcommand import (
    ELEVATION_REQUIRED_MARKER,
    ELEVATION_REQUIRED_STATUS,
    powershell_command_line,
)
from ccai.sysman.common.sshrunnersupport import LOSSLESS_DECODE_ERRORS, PERMISSIVE_EXPECTED_STATUS

from ccai.sysman.windows.runners.models import WindowsSshErrorType
from ccai.sysman.windows.runners.ssh import (
    WindowsSshCommandRunner,
    WindowsSshRunnerConfig,
)

from ccai.tests.sysman.windows.sshrunnertestserver import (
    LOOPBACK,
    SSH_BACKENDS,
    TEST_PASSWORD,
    TEST_USERNAME,
    RunnerTestServer,
    private_home,
)


@dataclass
class _FakeSshAgent:
    """
        Records each ``run_cmd`` call and returns queued results.
    """
    queued_results: list = field(default_factory=list)
    raise_on_run: Optional[BaseException] = None
    calls: list = field(default_factory=list)

    def run_cmd(self, command: str, **kwargs: Any) -> tuple:
        call = {"command": command}
        call.update(kwargs)
        self.calls.append(call)
        if self.raise_on_run is not None:
            raise self.raise_on_run
        if len(self.queued_results) > 0:
            return self.queued_results.pop(0)
        return (0, "", "")


def _runner(agent: _FakeSshAgent, **config) -> WindowsSshCommandRunner:
    rtnval = WindowsSshCommandRunner(WindowsSshRunnerConfig(agent=agent, **config))
    return rtnval


def _channel_lines(call: dict) -> list:
    """
        :returns: The channel text of a call split into its lines: the runner
                  script (decoded), the secret values (decoded), the payload
                  (base64, as sent).
    """
    lines = call["stdin"].split("\n")
    rtnval = [base64.b64decode(lines[0]).decode("utf-8")] + lines[1:]
    return rtnval


def test_ssh_runner_declares_its_capabilities():
    """
        The SSH runner declares private_stdin, binary_stdin, secret_args and
        streaming_output (interop 2.1.0).  Constructing it does not connect.
    """
    runner = WindowsSshCommandRunner(WindowsSshRunnerConfig(host="example.invalid"))
    declared = runner_capabilities(runner)
    testbase.assert_true(declared.private_stdin)
    testbase.assert_true(declared.binary_stdin)
    testbase.assert_true(declared.streaming_output)
    testbase.assert_true(declared.secret_args)
    testbase.assert_equal(runner.agent, None)
    return


def test_dry_run_sends_nothing():
    agent = _FakeSshAgent()
    result = _runner(agent, dry_run=True).run(["sc.exe", "query"], capture_bytes=True)
    testbase.assert_equal(agent.calls, [])
    testbase.assert_true(result.dry_run)
    testbase.assert_equal(result.stdout_bytes, b"")
    return


def test_exec_command_is_fixed_and_holds_nothing_of_the_argv():
    agent = _FakeSshAgent(queued_results=[(5, "out", "err")])
    result = _runner(agent, default_timeout=42).run(
        ["icacls.exe", "C:\\data dir", SecretArg("hunter2-value")], cwd="C:\\", env={"A": "1"},
    )
    call = agent.calls[0]
    testbase.assert_equal(call["command"], powershell_command_line())
    testbase.assert_true("icacls" not in call["command"])
    testbase.assert_equal(call["aspects"].expected_status, PERMISSIVE_EXPECTED_STATUS)
    testbase.assert_equal(call["aspects"].completion_timeout, 42)
    testbase.assert_equal(call["aspects"].decode_errors, LOSSLESS_DECODE_ERRORS)
    lines = _channel_lines(call)
    testbase.assert_true("'icacls.exe', 'C:\\data dir', $ccaiSecrets[0]" in lines[0])
    testbase.assert_true("hunter2-value" not in lines[0])
    testbase.assert_equal(base64.b64decode(lines[1]), b"hunter2-value")
    testbase.assert_equal((result.exit_code, result.stdout, result.stderr), (5, "out", "err"))
    testbase.assert_false(result.elevation_blocked)
    return


def test_powershell_path_is_the_configured_one():
    agent = _FakeSshAgent()
    _runner(agent, powershell_path="pwsh").run(["x"])
    testbase.assert_true(agent.calls[0]["command"].startswith("pwsh -NoLogo "))
    return


def test_text_stdin_is_sent_in_the_output_encoding_and_bytes_as_given():
    agent = _FakeSshAgent()
    _runner(agent).run(["more"], stdin="caf\u00e9")
    _runner(agent, output_encoding="cp1252").run(["more"], stdin="caf\u00e9")
    _runner(agent).run(["more"], stdin=b"\x00\xff")
    testbase.assert_equal(base64.b64decode(_channel_lines(agent.calls[0])[1]), "caf\u00e9".encode("utf-8"))
    testbase.assert_equal(base64.b64decode(_channel_lines(agent.calls[1])[1]), b"caf\xe9")
    testbase.assert_equal(base64.b64decode(_channel_lines(agent.calls[2])[1]), b"\x00\xff")
    testbase.assert_true("ReadToEnd" in _channel_lines(agent.calls[2])[0])
    agent = _FakeSshAgent()
    _runner(agent).run(["whoami"])
    testbase.assert_true("ReadToEnd" not in _channel_lines(agent.calls[0])[0])
    return


def test_output_encoding_decodes_the_raw_output_and_keeps_stdout_bytes():
    raw = b"Datentr\x84ger \xff"
    agent = _FakeSshAgent(queued_results=[(0, raw.decode("utf-8", LOSSLESS_DECODE_ERRORS), "")])
    result = _runner(agent, output_encoding="cp850").run(["vol"], capture_bytes=True)
    testbase.assert_equal(result.stdout, raw.decode("cp850", LOSSLESS_DECODE_ERRORS))
    testbase.assert_true(result.stdout.startswith("Datentr\u00e4ger"))
    testbase.assert_equal(result.stdout_bytes, raw)
    return


def test_elevation_refusal_is_an_elevation_blocked_result():
    agent = _FakeSshAgent(queued_results=[(ELEVATION_REQUIRED_STATUS, "", ELEVATION_REQUIRED_MARKER + "\r\n")])
    runner = _runner(agent)
    result = runner.run(["bcdedit.exe"], elevated=True)
    testbase.assert_true("IsInRole" in _channel_lines(agent.calls[0])[0])
    testbase.assert_true(result.elevation_blocked)
    testbase.assert_equal(result.exit_code, -1)
    testbase.assert_true("not elevated" in result.stderr)
    testbase.assert_equal(runner.get_metrics().elevation_block_count, 1)
    testbase.assert_equal(runner.get_metrics().failure_count, 1)
    return


def test_a_programs_own_status_740_is_not_an_elevation_refusal():
    agent = _FakeSshAgent(queued_results=[(740, "", "The requested operation requires elevation.\r\n")])
    result = _runner(agent).run(["setup.exe"], elevated=True)
    testbase.assert_false(result.elevation_blocked)
    testbase.assert_equal(result.exit_code, 740)
    return


def test_skip_elevation_check_leaves_the_check_out():
    agent = _FakeSshAgent()
    _runner(agent, skip_elevation_check=True).run(["bcdedit.exe"], elevated=True)
    testbase.assert_true("IsInRole" not in _channel_lines(agent.calls[0])[0])
    return


def test_timeout_and_errors_of_both_backends_are_classified():
    from ccai.interop.protocols.ssh.exceptions import SshAuthenticationError, SshHostKeyError
    # paramiko's exceptions are checked while an interop 1.x with the
    # paramiko backend is installed; interop 2.0 removed paramiko (W12 P4).
    paramiko = _installed_paramiko()

    runner = _runner(_FakeSshAgent(raise_on_run=socket.timeout()))
    result = runner.run(["ping.exe", "-t", "h"])
    testbase.assert_true(result.timed_out)
    testbase.assert_equal(runner.get_metrics().last_error_type, WindowsSshErrorType.TIMEOUT_ERROR)

    cases = [
        (SshAuthenticationError("denied"), WindowsSshErrorType.AUTH_ERROR),
        (SshHostKeyError("changed"), WindowsSshErrorType.HOST_KEY_ERROR),
    ]
    if paramiko is not None:
        cases.extend([
            (paramiko.AuthenticationException("denied"), WindowsSshErrorType.AUTH_ERROR),
            (paramiko.BadHostKeyException("h", mock.Mock(), mock.Mock()), WindowsSshErrorType.HOST_KEY_ERROR),
        ])
    for error, expected in cases:
        runner = _runner(_FakeSshAgent(raise_on_run=error))
        result = runner.run(["whoami"])
        testbase.assert_equal(result.exit_code, -1)
        testbase.assert_false(result.elevation_blocked)
        testbase.assert_equal(runner.get_metrics().last_error_type, expected, repr(error))
    return


def test_misuse_is_raised_before_anything_is_sent():
    for kwargs in ({"args": []}, {"args": ["x"], "env": {"A=B": "1"}}):
        agent = _FakeSshAgent()
        raised = None
        try:
            _runner(agent).run(**kwargs)
        except SemanticError as err:
            raised = err
        testbase.assert_true(raised is not None, repr(kwargs))
        testbase.assert_equal(agent.calls, [])
    return


def test_missing_host_is_a_configuration_error_at_run_time():
    runner = WindowsSshCommandRunner(WindowsSshRunnerConfig())
    raised = None
    try:
        runner.run(["whoami"])
    except ConfigurationError as err:
        raised = err
    testbase.assert_true(raised is not None)
    return


def test_agent_is_built_on_first_run_with_only_the_settings_given():
    captured = []

    def fake_agent(*, host, primary_credential, **kwargs):
        captured.append({"host": host, "credential": primary_credential, "kwargs": kwargs})
        return _FakeSshAgent()

    from ccai.interop.aspects import AspectsCmd
    from ccai.credentials.sshcredential import SshCredential

    with mock.patch("ccai.sysman.windows.runners.ssh._import_ssh_deps",
                    return_value=(fake_agent, AspectsCmd, SshCredential)):
        runner = WindowsSshCommandRunner(WindowsSshRunnerConfig(host="w.example", username="admin"))
        testbase.assert_equal(captured, [])
        runner.run(["whoami"])
        WindowsSshCommandRunner(WindowsSshRunnerConfig(
            host="w.example", username="admin", backend="native", known_hosts_path="/kh", verify_host_keys=False,
        )).run(["whoami"])
    testbase.assert_equal(captured[0]["kwargs"], {"port": 22})
    testbase.assert_equal(captured[0]["credential"].username, "admin")
    testbase.assert_equal(captured[1]["kwargs"],
                          {"port": 22, "backend": "native", "known_hosts_path": "/kh", "verify_host_keys": False})
    return


# ----------------------------------------------------------------------
# End to end: the embedded SSH server, interop's SshAgent, both backends
# ----------------------------------------------------------------------

# Prints its argv and stdin (ascii(), so the output is ASCII whatever the
# program's output encoding: cp1252 on Windows), the working directory and
# CCAI_P3, and exits with status 3.
PROGRAM = (
    "import os, sys; data = sys.stdin.buffer.read(); "
    "print(ascii(sys.argv[1:])); print(ascii(data)); print(ascii(os.getcwd())); "
    "print(ascii(os.environ.get('CCAI_P3'))); sys.exit(3)"
)


def _powershell_path() -> str:
    """
        :returns: The PowerShell the target side runs: Windows PowerShell on
                  Windows (what Windows OpenSSH hosts have), pwsh elsewhere.
    """
    names = ("powershell", "pwsh") if os.name == "nt" else ("pwsh",)
    for name in names:
        path = shutil.which(name)
        if path is not None:
            return path
    raise SkipError("The end-to-end Windows SSH runner tests need PowerShell (powershell.exe or pwsh).")


def _e2e_runner(server: RunnerTestServer, backend: str, **config) -> WindowsSshCommandRunner:
    # A short inactivity timeout, so a program that waits on its stdin fails
    # the test quickly instead of after interop's default.
    from ccai.interop.aspects import AspectsCmd
    aspects = AspectsCmd(connection_timeout=20, connection_interval=0.2, inactivity_timeout=60,
                         inactivity_interval=0.01, completion_timeout=120)
    options = {"host": LOOPBACK, "port": server.port, "username": TEST_USERNAME, "password": TEST_PASSWORD,
               "known_hosts_path": server.known_hosts_path, "backend": backend, "default_timeout": 120,
               "aspects": aspects, "powershell_path": _powershell_path()}
    options.update(config)
    rtnval = WindowsSshCommandRunner(WindowsSshRunnerConfig(**options))
    return rtnval


def test_end_to_end_exact_argv_bytes_cwd_env_and_status_on_both_backends():
    _powershell_path()
    secrets = ["pa ss'\"$x`y`\n\n", "", "\u00fcn\u00ef", 'back\\\\"slash\\']
    payload = b"\x00\xff\r\nbin\x1a"
    for backend in SSH_BACKENDS:
        with private_home():
            with RunnerTestServer() as server:
                workdir = os.path.join(server.workdir, "sub dir")
                os.mkdir(workdir)
                runner = _e2e_runner(server, backend)
                args = [sys.executable, "-c", PROGRAM, SecretArg(secrets[0]), "plain", "", 'a "q" \u2019b \\',
                        SecretArg(secrets[1]), SecretArg(secrets[2]), SecretArg(secrets[3])]
                result = runner.run(args, stdin=payload, cwd=workdir, env={"CCAI_P3": "v'1 \u2018"},
                                    capture_bytes=True)
                exec_commands = list(server.exec_commands)
            testbase.assert_equal(server.leftover_threads, [], backend)

        context = "%s: %r" % (backend, result)
        lines = result.stdout.splitlines()
        testbase.assert_equal(result.exit_code, 3, context)
        testbase.assert_equal(
            lines[0], ascii([secrets[0], "plain", "", 'a "q" \u2019b \\', secrets[1], secrets[2], secrets[3]]),
            context,
        )
        testbase.assert_equal(lines[1], ascii(payload), context)
        testbase.assert_equal(os.path.normcase(os.path.realpath(ast.literal_eval(lines[2]))),
                              os.path.normcase(os.path.realpath(workdir)), context)
        testbase.assert_equal(lines[3], ascii("v'1 \u2018"), context)
        testbase.assert_equal(exec_commands, [powershell_command_line(powershell_path=_powershell_path())],
                              context)
    return


def test_end_to_end_raw_output_and_no_stdin_on_both_backends():
    _powershell_path()
    program = "import sys; d = sys.stdin.buffer.read(); sys.stdout.buffer.write(b'\\xff\\x00\\r\\n' + d)"
    for backend in SSH_BACKENDS:
        with private_home():
            with RunnerTestServer() as server:
                runner = _e2e_runner(server, backend)
                with_text = runner.run([sys.executable, "-c", program], stdin="l\u00efne", capture_bytes=True)
                without = runner.run([sys.executable, "-c", program], capture_bytes=True)
            testbase.assert_equal(server.leftover_threads, [], backend)
        testbase.assert_equal(with_text.exit_code, 0, "%s: %r" % (backend, with_text))
        testbase.assert_equal(with_text.stdout_bytes, b"\xff\x00\r\n" + "l\u00efne".encode("utf-8"), backend)
        testbase.assert_equal(without.exit_code, 0, "%s: %r" % (backend, without))
        testbase.assert_equal(without.stdout_bytes, b"\xff\x00\r\n", backend)
        testbase.assert_equal(runner.get_metrics().success_count, 2, backend)
    return


def test_end_to_end_missing_program_is_a_failed_result():
    _powershell_path()
    with private_home():
        with RunnerTestServer() as server:
            result = _e2e_runner(server, "native").run(["ccai-no-such-program-p3", "x"])
        testbase.assert_equal(server.leftover_threads, [])
    testbase.assert_true(result.exit_code not in (0, -1), repr(result))
    testbase.assert_true(len(result.stderr.strip()) > 0, repr(result))
    return


def test_end_to_end_wrong_password_is_an_auth_error_on_both_backends():
    _powershell_path()
    for backend in SSH_BACKENDS:
        with private_home():
            with RunnerTestServer() as server:
                runner = _e2e_runner(server, backend, password="wrong-password")
                result = runner.run(["whoami"])
                exec_commands = list(server.exec_commands)
            testbase.assert_equal(server.leftover_threads, [], backend)
        testbase.assert_equal(result.exit_code, -1, backend)
        testbase.assert_equal(exec_commands, [], backend)
        testbase.assert_equal(runner.get_metrics().last_error_type, WindowsSshErrorType.AUTH_ERROR,
                              "%s: %s" % (backend, runner.get_metrics().last_error))
    return


def test_end_to_end_elevation_check_on_windows():
    """
        On Windows the program runs with ``elevated=True`` exactly when the
        logon token is an Administrator's (GitHub's runners are); otherwise
        the result is elevation_blocked and nothing ran.
    """
    if os.name != "nt":
        raise SkipError("The Administrator token check is Windows only.")
    _powershell_path()
    is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    with private_home():
        with RunnerTestServer() as server:
            result = _e2e_runner(server, "native").run([sys.executable, "-c", "print('ran')"], elevated=True)
        testbase.assert_equal(server.leftover_threads, [])
    if is_admin:
        testbase.assert_equal(result.exit_code, 0, repr(result))
        testbase.assert_false(result.elevation_blocked)
        testbase.assert_equal(result.stdout.strip(), "ran")
    else:
        testbase.assert_true(result.elevation_blocked, repr(result))
        testbase.assert_equal(result.stdout, "")
    return


def _installed_paramiko():
    """
        :returns: The paramiko module when it is installed (interop 1.x
                  brings it), otherwise None (interop 2.0 removed it).
    """
    import importlib
    import importlib.util

    rtnval = None
    if importlib.util.find_spec("paramiko") is not None:
        rtnval = importlib.import_module("paramiko")
    return rtnval


# ----------------------------------------------------------------------
# Streaming output (stream_output=True, interop 2.1.0)
# ----------------------------------------------------------------------
class _ChunkingAgent(_FakeSshAgent):
    """
        Passes ``out_chunks`` / ``err_chunks`` to the run_cmd callbacks it is
        given, then returns their concatenation (or raises ``raise_on_run``).
    """

    def __init__(self, out_chunks=(), err_chunks=(), raise_on_run=None):
        super().__init__(raise_on_run=raise_on_run)
        self.out_chunks = list(out_chunks)
        self.err_chunks = list(err_chunks)

    def run_cmd(self, command, **kwargs):
        self.calls.append(dict(kwargs, command=command))
        for name, chunks in (("on_output", self.out_chunks), ("on_error", self.err_chunks)):
            if name in kwargs:
                for chunk in chunks:
                    kwargs[name](chunk)
        if self.raise_on_run is not None:
            raise self.raise_on_run
        return (0, "".join(self.out_chunks), "".join(self.err_chunks))


class _CallbackStop(Exception):
    pass


def test_stream_output_passes_the_chunks_while_the_command_runs():
    agent = _ChunkingAgent(out_chunks=["one ", "two\n"], err_chunks=["warn\n"])
    out, err = [], []
    result = _runner(agent).run(["prog"], on_output=out.append, on_error=err.append, stream_output=True)
    testbase.assert_equal(out, ["one ", "two\n"])
    testbase.assert_equal(err, ["warn\n"])
    testbase.assert_equal((result.exit_code, result.stdout, result.stderr), (0, "one two\n", "warn\n"))
    return


def test_without_stream_output_the_callbacks_get_the_output_once():
    agent = _ChunkingAgent(out_chunks=["one ", "two\n"], err_chunks=["warn\n"])
    out, err = [], []
    _runner(agent).run(["prog"], on_output=out.append, on_error=err.append)
    testbase.assert_false("on_output" in agent.calls[0] or "on_error" in agent.calls[0], repr(agent.calls))
    testbase.assert_equal((out, err), (["one two\n"], ["warn\n"]))
    return


def test_a_failing_stream_callback_propagates_and_a_transport_failure_is_a_result():
    def on_output(text):
        raise _CallbackStop(text)

    raised = None
    try:
        _runner(_ChunkingAgent(out_chunks=["x"])).run(["prog"], on_output=on_output, stream_output=True)
    except _CallbackStop as xcpt:
        raised = xcpt
    testbase.assert_true(raised is not None, "the callback's exception was turned into a result")

    out = []
    agent = _ChunkingAgent(out_chunks=["partial"], raise_on_run=RuntimeError("connection reset"))
    result = _runner(agent).run(["prog"], on_output=out.append, stream_output=True)
    testbase.assert_equal(result.exit_code, -1)
    testbase.assert_equal(out, ["partial"])
    return


def test_stream_output_redecodes_chunks_in_the_output_encoding():
    """
        cp850 output arrives as SshAgent's lossless UTF-8 text; each chunk is
        decoded in cp850 before it reaches the callback.
        UTF-16-LE characters split between chunks arrive whole.
    """
    def lossless(data):
        return data.decode("utf-8", "surrogateescape")

    out = []
    agent = _ChunkingAgent(out_chunks=[lossless("caf\u00e9".encode("cp850"))])
    _runner(agent, output_encoding="cp850").run(["prog"], on_output=out.append, stream_output=True)
    testbase.assert_equal(out, ["caf\u00e9"])

    data = "h\u00e9".encode("utf-16-le")
    out = []
    agent = _ChunkingAgent(out_chunks=[lossless(data[:3]), lossless(data[3:])])
    _runner(agent, output_encoding="utf-16-le").run(["prog"], on_output=out.append, stream_output=True)
    testbase.assert_equal("".join(out), "h\u00e9")
    return


def test_end_to_end_stream_output_arrives_before_the_command_finishes_on_both_backends():
    """
        The program prints a line, then waits until the callback has created
        a marker file: it only prints 'second' when the first line reached
        the callback while it was running.
    """
    _powershell_path()
    import tempfile
    program = (
        "import os, sys, time\n"
        "marker = sys.argv[1]\n"
        "print('first', flush=True)\n"
        "end = time.monotonic() + 30\n"
        "while not os.path.exists(marker) and time.monotonic() < end:\n"
        "    time.sleep(0.02)\n"
        "print('second' if os.path.exists(marker) else 'not-streamed', flush=True)\n"
    )
    for backend in SSH_BACKENDS:
        with private_home():
            with RunnerTestServer() as server:
                marker = os.path.join(tempfile.mkdtemp(dir=server.workdir), "marker")
                chunks = []

                def on_output(text, marker=marker, chunks=chunks):
                    chunks.append(text)
                    if not os.path.exists(marker):
                        with open(marker, "w") as marker_file:
                            marker_file.write("x")
                    return

                runner = _e2e_runner(server, backend)
                result = runner.run([sys.executable, "-c", program, marker], on_output=on_output,
                                    stream_output=True)
            testbase.assert_equal(server.leftover_threads, [], backend)
        context = "%s: %r %r" % (backend, result, chunks)
        testbase.assert_equal(result.exit_code, 0, context)
        testbase.assert_equal(result.stdout.splitlines(), ["first", "second"], context)
        testbase.assert_equal("".join(chunks), result.stdout, context)
    return
