"""
    Tests for :class:`WindowsSshCommandRunner`.

    The SSH runner is a skeleton whose dispatch raises
    :class:`NotImplementedError`, so it declares no foundations runner
    capability.
"""

from ccai import testbase

from ccai.interfaces.icommandrunner import RunnerCapabilities, runner_capabilities

from ccai.sysman.windows.runners.ssh import (
    WindowsSshCommandRunner,
    WindowsSshRunnerConfig,
)


def test_ssh_runner_declares_no_capabilities():
    """
        W11 F2: the skeleton SSH runner declares nothing, so every
        capability flag reads as False.
    """
    runner = WindowsSshCommandRunner(WindowsSshRunnerConfig(host="example.invalid"))
    declared = runner_capabilities(runner)
    testbase.assert_equal(declared, RunnerCapabilities())
    testbase.assert_false(declared.private_stdin)
    testbase.assert_false(declared.binary_stdin)
    testbase.assert_false(declared.streaming_output)
    testbase.assert_false(declared.secret_args)
    return
