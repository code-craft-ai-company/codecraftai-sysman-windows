"""
    Command runner implementations for the Windows sysman package.

    Public surface:

    - :class:`WindowsLocalCommandRunner` -- subprocess-backed local
      runner that satisfies
      :class:`ccai.interfaces.icommandrunner.ICommandRunner`.
      Performs an Administrator-token pre-check at construction time
      and refuses ``elevated=True`` calls when the host process is
      not elevated, surfacing the refusal as a typed
      :class:`WindowsRunResult` with ``elevation_blocked=True``.
      Declares every foundations 1.4.0 runner capability
      (``private_stdin``, ``binary_stdin``, ``streaming_output``,
      ``secret_args``).
    - :class:`WindowsSshCommandRunner` -- SSH runner with the public
      surface of the local runner, backed by codecraftai-interop's
      ``SshAgent`` (either interop SSH backend) against an OpenSSH
      Server.  ``elevated=True`` is checked on the target and refused
      as an ``elevation_blocked`` result without an Administrator
      token.
    - :class:`WindowsRunResult` -- the runner result dataclass.
    - The aspect classes for retry, timeout, and persistence.
"""

from ccai.sysman.windows.runners.aspects import (
    IWindowsExecutionAspect,
    WindowsPersistenceAspect,
    WindowsPersistenceAspectConfig,
    WindowsRetryAspect,
    WindowsRetryAspectConfig,
    WindowsRetryDecision,
    WindowsTimeoutAspect,
    WindowsTimeoutAspectConfig,
)
from ccai.sysman.windows.runners.local import (
    WindowsLocalCommandRunner,
    WindowsLocalRunnerConfig,
)
from ccai.sysman.windows.runners.models import (
    RunResult,
    WindowsExecutionContext,
    WindowsRunRecord,
    WindowsRunResult,
    WindowsSshErrorType,
    WindowsSshReliabilityMetrics,
)
from ccai.sysman.windows.runners.ssh import (
    WindowsSshCommandRunner,
    WindowsSshRunnerConfig,
)


__all__ = [
    "IWindowsExecutionAspect",
    "RunResult",
    "WindowsExecutionContext",
    "WindowsLocalCommandRunner",
    "WindowsLocalRunnerConfig",
    "WindowsPersistenceAspect",
    "WindowsPersistenceAspectConfig",
    "WindowsRetryAspect",
    "WindowsRetryAspectConfig",
    "WindowsRetryDecision",
    "WindowsRunRecord",
    "WindowsRunResult",
    "WindowsSshCommandRunner",
    "WindowsSshErrorType",
    "WindowsSshReliabilityMetrics",
    "WindowsSshRunnerConfig",
    "WindowsTimeoutAspect",
    "WindowsTimeoutAspectConfig",
]
