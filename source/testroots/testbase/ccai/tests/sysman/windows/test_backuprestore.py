"""
    Tests for :class:`WindowsBackupRestoreManager`.

    All tests use a ``_MockCommandRunner`` that records every
    ``run`` call and returns pre-seeded :class:`RunResult`
    values.  PowerShell scripts are matched by prefix.  No live
    PowerShell is invoked.
"""

from dataclasses import dataclass, field
from typing import Callable, Optional

from ccai import testbase

from ccai.interfaces.icommandrunner import RunResult

from ccai.sysman.windows.backuprestore import (
    WindowsBackupActionStatus,
    WindowsBackupJobSpec,
    WindowsBackupKind,
    WindowsBackupManagerConfig,
    WindowsBackupQueryError,
    WindowsBackupRestoreManager,
    _serialise_spec,
)


_DEFAULT_JOB_DIR = r"C:\ProgramData\CodeCraftAI\backup\jobs"


def _spec_path(*, job_id: str) -> str:
    """
        Compose the canonical spec path for a given job id.
    """
    rtnval = "{}\\{}.json".format(_DEFAULT_JOB_DIR, job_id)
    return rtnval


@dataclass
class _MockCommandRunner:
    """
        Minimal ``ICommandRunner`` stand-in.
    """

    results: dict = field(default_factory=dict)
    default_result: Optional[RunResult] = None
    calls: list = field(default_factory=list)
    script_results: dict = field(default_factory=dict)

    def run(
        self,
        args: list,
        *,
        elevated: bool = False,
        cwd: Optional[str] = None,
        env: Optional[dict] = None,
        stdin: Optional[str] = None,
        timeout: Optional[float] = None,
        on_output: Optional[Callable[[str], None]] = None,
        on_error: Optional[Callable[[str], None]] = None,
        capture_output: bool = True,
    ) -> RunResult:
        call_record = {
            "args": list(args),
            "elevated": elevated,
            "stdin": stdin,
            "env": env,
        }
        self.calls.append(call_record)

        if (
            len(args) == 5
            and args[0].lower().startswith("powershell")
        ):
            script = args[4]
            for key_prefix, result in self.script_results.items():
                if script.startswith(key_prefix):
                    return result

        key = tuple(args)
        if key in self.results:
            rtnval = self.results[key]
            return rtnval

        if self.default_result is not None:
            rtnval = self.default_result
            return rtnval

        rtnval = RunResult(exit_code=0, stdout="", stderr="")
        return rtnval


def _seed_test_path(
    runner: _MockCommandRunner,
    *,
    path: str,
    exists: bool,
) -> None:
    """
        Seed ``Test-Path -Path '<path>'`` to report ``True`` /
        ``False`` per ``exists``.
    """
    prefix = "Test-Path -Path '{}'".format(path)
    if exists:
        result = RunResult(exit_code=0, stdout="True\n", stderr="")
    else:
        result = RunResult(exit_code=0, stdout="False\n", stderr="")
    runner.script_results[prefix] = result
    return


def _seed_get_content(
    runner: _MockCommandRunner,
    *,
    path: str,
    body: Optional[str],
) -> None:
    """
        Seed ``Get-Content -Path '<path>' -Raw -ErrorAction Stop``.
    """
    prefix = "Get-Content -Path '{}' -Raw".format(path)
    if body is None:
        result = RunResult(
            exit_code=1, stdout="", stderr="Cannot find path",
        )
    else:
        result = RunResult(exit_code=0, stdout=body, stderr="")
    runner.script_results[prefix] = result
    return


def _seed_get_childitem(
    runner: _MockCommandRunner,
    *,
    path: str,
    listing: Optional[list],
) -> None:
    """
        Seed ``Get-ChildItem -Path '<path>' -Filter '*.json' ...``.
    """
    prefix = (
        "Get-ChildItem -Path '{}' -Filter '*.json' "
        "-ErrorAction Stop"
    ).format(path)
    if listing is None:
        result = RunResult(
            exit_code=1,
            stdout="",
            stderr="Cannot find path '{}': does not exist".format(path),
        )
    else:
        result = RunResult(
            exit_code=0,
            stdout="\n".join(listing),
            stderr="",
        )
    runner.script_results[prefix] = result
    return


def _make_spec_wbadmin() -> WindowsBackupJobSpec:
    rtnval = WindowsBackupJobSpec(
        id="server-system",
        kind=WindowsBackupKind.WBADMIN,
        source_paths=[r"C:\\"],
        destination=r"E:",
    )
    return rtnval


def _make_spec_robocopy() -> WindowsBackupJobSpec:
    rtnval = WindowsBackupJobSpec(
        id="docs-mirror",
        kind=WindowsBackupKind.ROBOCOPY,
        source_paths=[r"C:\Users\Public\Documents"],
        destination=r"D:\Backups\PublicDocs",
    )
    return rtnval


def _make_spec_restic_encrypted() -> WindowsBackupJobSpec:
    rtnval = WindowsBackupJobSpec(
        id="restic-repo",
        kind=WindowsBackupKind.RESTIC,
        source_paths=[r"C:\Users\me\work"],
        destination=r"D:\Backups\restic-repo",
        encryption_passphrase="topsecret-passphrase",
    )
    return rtnval


# ----------------------------------------------------------------------
# create_backup_job
# ----------------------------------------------------------------------


def test_create_backup_job_persists_spec():
    """
        create_backup_job dispatches a PowerShell ``Set-Content``
        script with the JSON payload on stdin and
        ``elevated=True``.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_wbadmin()
    spec_path = _spec_path(job_id=spec.id)
    _seed_get_content(runner, path=spec_path, body=None)

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.create_backup_job(spec=spec)

    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.SUCCESS,
    )
    set_content_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and c["args"][0].lower().startswith("powershell")
            and "Set-Content" in c["args"][4]
        )
    ]
    testbase.assert_equal(len(set_content_calls), 1)
    testbase.assert_true(spec_path in set_content_calls[0]["args"][4])
    testbase.assert_equal(set_content_calls[0]["elevated"], True)
    testbase.assert_true(set_content_calls[0]["stdin"] is not None)
    testbase.assert_true(
        "\"id\": \"server-system\"" in set_content_calls[0]["stdin"],
    )
    return


def test_create_backup_job_skipped_when_present():
    """
        create_backup_job returns SKIPPED on byte-equivalent
        on-disk content.
    """
    runner = _MockCommandRunner()
    spec = _make_spec_robocopy()
    spec_path = _spec_path(job_id=spec.id)
    _seed_get_content(
        runner, path=spec_path, body=_serialise_spec(spec=spec),
    )

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.create_backup_job(spec=spec)

    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.SKIPPED,
    )
    set_content_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and "Set-Content" in c["args"][4]
        )
    ]
    testbase.assert_equal(len(set_content_calls), 0)
    return


def test_create_backup_job_dry_run():
    """
        create_backup_job under dry-run does not invoke the
        runner.
    """
    runner = _MockCommandRunner()
    config = WindowsBackupManagerConfig(elevated=True, dry_run=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)

    result = manager.create_backup_job(spec=_make_spec_wbadmin())

    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.DRY_RUN,
    )
    testbase.assert_equal(len(runner.calls), 0)
    return


# ----------------------------------------------------------------------
# delete_backup_job
# ----------------------------------------------------------------------


def test_delete_backup_job_invokes_remove():
    """
        delete_backup_job dispatches PowerShell ``Remove-Item``.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec_path = _spec_path(job_id="server-system")
    _seed_test_path(runner, path=spec_path, exists=True)

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.delete_backup_job(job_id="server-system")

    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.SUCCESS,
    )
    rm_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and "Remove-Item" in c["args"][4]
        )
    ]
    testbase.assert_equal(len(rm_calls), 1)
    testbase.assert_true(spec_path in rm_calls[0]["args"][4])
    testbase.assert_equal(rm_calls[0]["elevated"], True)
    return


# ----------------------------------------------------------------------
# run_backup_now
# ----------------------------------------------------------------------


def test_run_backup_now_dispatches_wbadmin():
    """
        run_backup_now with kind=WBADMIN dispatches
        ``wbadmin start backup``.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_wbadmin()
    spec_path = _spec_path(job_id=spec.id)
    _seed_get_content(
        runner, path=spec_path, body=_serialise_spec(spec=spec),
    )

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.run_backup_now(job_id=spec.id)

    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.SUCCESS,
    )
    wb_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and "wbadmin start backup" in c["args"][4]
        )
    ]
    testbase.assert_equal(len(wb_calls), 1)
    script = wb_calls[0]["args"][4]
    testbase.assert_true("-backupTarget:E:" in script)
    testbase.assert_true("-include:" in script)
    testbase.assert_true("-allCritical" in script)
    testbase.assert_true("-quiet" in script)
    testbase.assert_equal(wb_calls[0]["elevated"], True)
    return


def test_run_backup_now_dispatches_robocopy():
    """
        run_backup_now with kind=ROBOCOPY dispatches Robocopy
        with /MIR /COPYALL flags.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=1, stdout="", stderr="")
    spec = _make_spec_robocopy()
    spec_path = _spec_path(job_id=spec.id)
    _seed_get_content(
        runner, path=spec_path, body=_serialise_spec(spec=spec),
    )

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.run_backup_now(job_id=spec.id)

    # Robocopy exit code 1 indicates files copied; treated as
    # SUCCESS.
    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.SUCCESS,
    )
    rc_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and "Robocopy" in c["args"][4]
        )
    ]
    testbase.assert_equal(len(rc_calls), 1)
    script = rc_calls[0]["args"][4]
    testbase.assert_true("/MIR" in script)
    testbase.assert_true("/COPYALL" in script)
    testbase.assert_true(r"C:\Users\Public\Documents" in script)
    testbase.assert_true(r"D:\Backups\PublicDocs" in script)
    return


def test_run_backup_now_dispatches_restic():
    """
        run_backup_now with kind=RESTIC dispatches ``restic`` with
        the passphrase in the child environment as ``RESTIC_PASSWORD``
        (MYT-645, D38): never on the argv, never on stdin, and no
        ``--password-file=-`` (restic has no stdin convention for it).
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_restic_encrypted()
    spec_path = _spec_path(job_id=spec.id)
    forged = _serialise_spec(spec=spec).replace(
        "\"***REDACTED***\"",
        "\"topsecret-passphrase\"",
    )
    _seed_get_content(runner, path=spec_path, body=forged)

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.run_backup_now(job_id=spec.id)

    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.SUCCESS,
    )
    restic_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and c["args"][4].startswith("restic ")
        )
    ]
    testbase.assert_equal(len(restic_calls), 1)
    script = restic_calls[0]["args"][4]
    testbase.assert_true("--password-file" not in script)
    testbase.assert_true("backup" in script)
    testbase.assert_true("topsecret-passphrase" not in script)
    testbase.assert_equal(restic_calls[0]["stdin"], None)
    testbase.assert_equal(
        restic_calls[0]["env"],
        {"RESTIC_PASSWORD": "topsecret-passphrase"},
    )
    return


# ----------------------------------------------------------------------
# list_backups
# ----------------------------------------------------------------------


def test_list_backups_parses_get_childitem_output():
    """
        list_backups invokes Get-ChildItem and Get-Content per
        spec, plus ``wbadmin get versions`` for any WBADMIN
        spec.
    """
    runner = _MockCommandRunner()
    wb_spec = _make_spec_wbadmin()
    rc_spec = _make_spec_robocopy()
    _seed_get_childitem(
        runner,
        path=_DEFAULT_JOB_DIR,
        listing=[
            "{}.json".format(wb_spec.id),
            "{}.json".format(rc_spec.id),
        ],
    )
    _seed_get_content(
        runner,
        path=_spec_path(job_id=wb_spec.id),
        body=_serialise_spec(spec=wb_spec),
    )
    _seed_get_content(
        runner,
        path=_spec_path(job_id=rc_spec.id),
        body=_serialise_spec(spec=rc_spec),
    )
    runner.script_results["wbadmin get versions"] = RunResult(
        exit_code=0,
        stdout=(
            "Backup time: 04/24/2026-12:00\n"
            "Version identifier: 04/24/2026-12:00\n"
            "Backup time: 04/23/2026-12:00\n"
            "Version identifier: 04/23/2026-12:00\n"
        ),
        stderr="",
    )

    manager = WindowsBackupRestoreManager(runner=runner)
    results = manager.list_backups()

    testbase.assert_equal(len(results), 4)
    persisted_ids = [r.id for r in results]
    testbase.assert_true(wb_spec.id in persisted_ids)
    testbase.assert_true(rc_spec.id in persisted_ids)
    testbase.assert_true("04/24/2026-12:00" in persisted_ids)
    return


# ----------------------------------------------------------------------
# restore_from_backup
# ----------------------------------------------------------------------


def test_restore_from_backup_invokes_wbadmin():
    """
        restore_from_backup with kind=WBADMIN dispatches ``wbadmin
        start recovery`` for the latest version reported by ``wbadmin
        get versions`` (MYT-488, D38): ``-items`` are the job's
        source paths, ``-recoveryTarget`` the target, ``-backupTarget``
        with ``-machine`` the job's destination.  The job id is never
        used as the version.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_wbadmin()
    spec_path = _spec_path(job_id=spec.id)
    _seed_get_content(
        runner, path=spec_path, body=_serialise_spec(spec=spec),
    )

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.restore_from_backup(
        job_id=spec.id, target=r"D:\restore",
    )

    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.SUCCESS,
    )
    wb_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and "wbadmin start recovery" in c["args"][4]
        )
    ]
    testbase.assert_equal(len(wb_calls), 1)
    script = wb_calls[0]["args"][4]
    testbase.assert_true("server-system" not in script)
    testbase.assert_true(
        "wbadmin get versions '-backupTarget:{}'".format(spec.destination)
        in script,
    )
    testbase.assert_true(
        "[datetime]::ParseExact($_, 'MM/dd/yyyy-HH:mm', "
        "[Globalization.CultureInfo]::InvariantCulture)" in script,
    )
    testbase.assert_true("Select-Object -Last 1" in script)
    testbase.assert_true(
        "wbadmin start recovery ('-version:' + $ccaiVersion) "
        "'-itemType:File' "
        "'-items:{items}' "
        "'-backupTarget:{dest}' "
        "('-machine:' + $env:COMPUTERNAME) "
        "'-recoveryTarget:D:\\restore' "
        "-recursive -quiet".format(
            items=",".join(spec.source_paths), dest=spec.destination,
        ) in script,
    )
    testbase.assert_true(script.endswith("exit $LASTEXITCODE"))
    return


def test_restore_from_backup_explicit_wbadmin_version():
    """
        MYT-488 (D38): an explicit ``version`` is restored as given
        (no ``wbadmin get versions`` lookup); a value that is not in
        wbadmin's ``MM/DD/YYYY-HH:MM`` form is rejected before any
        command runs.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_wbadmin()
    _seed_get_content(
        runner,
        path=_spec_path(job_id=spec.id),
        body=_serialise_spec(spec=spec),
    )
    manager = WindowsBackupRestoreManager(
        runner=runner, config=WindowsBackupManagerConfig(elevated=True),
    )
    result = manager.restore_from_backup(
        job_id=spec.id, target=r"D:\restore", version="04/24/2026-12:00",
    )
    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.SUCCESS,
    )
    wb_calls = [
        c for c in runner.calls
        if len(c["args"]) == 5 and "wbadmin start recovery" in c["args"][4]
    ]
    testbase.assert_equal(len(wb_calls), 1)
    script = wb_calls[0]["args"][4]
    testbase.assert_true("$ccaiVersion = '04/24/2026-12:00'" in script)
    testbase.assert_true("wbadmin get versions" not in script)

    bad_runner = _MockCommandRunner()
    bad_manager = WindowsBackupRestoreManager(
        runner=bad_runner, config=WindowsBackupManagerConfig(elevated=True),
    )
    bad = bad_manager.restore_from_backup(
        job_id=spec.id, target=r"D:\restore", version="latest'; calc",
    )
    testbase.assert_equal(bad.status, WindowsBackupActionStatus.FAILED)
    testbase.assert_equal(bad_runner.calls, [])
    return


def test_restore_from_backup_invokes_robocopy():
    """
        restore_from_backup with kind=ROBOCOPY reverses
        direction (destination -> target).
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_robocopy()
    spec_path = _spec_path(job_id=spec.id)
    _seed_get_content(
        runner, path=spec_path, body=_serialise_spec(spec=spec),
    )

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.restore_from_backup(
        job_id=spec.id, target=r"D:\restored",
    )

    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.SUCCESS,
    )
    rc_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and "Robocopy" in c["args"][4]
        )
    ]
    testbase.assert_equal(len(rc_calls), 1)
    script = rc_calls[0]["args"][4]
    testbase.assert_true(r"D:\Backups\PublicDocs" in script)
    testbase.assert_true(r"D:\restored" in script)
    return


# ----------------------------------------------------------------------
# verify_backup
# ----------------------------------------------------------------------


def test_verify_backup_invokes_wbadmin_get_items():
    """
        verify_backup with kind=WBADMIN dispatches
        ``wbadmin get items``.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_wbadmin()
    spec_path = _spec_path(job_id=spec.id)
    _seed_get_content(
        runner, path=spec_path, body=_serialise_spec(spec=spec),
    )

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.verify_backup(job_id=spec.id)

    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.SUCCESS,
    )
    wb_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and "wbadmin get items" in c["args"][4]
        )
    ]
    testbase.assert_equal(len(wb_calls), 1)
    return


def test_verify_backup_invokes_restic_check():
    """
        verify_backup with kind=RESTIC dispatches ``restic check``
        with the passphrase in ``RESTIC_PASSWORD`` (MYT-645, D38).
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_restic_encrypted()
    spec_path = _spec_path(job_id=spec.id)
    forged = _serialise_spec(spec=spec).replace(
        "\"***REDACTED***\"",
        "\"topsecret-passphrase\"",
    )
    _seed_get_content(runner, path=spec_path, body=forged)

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.verify_backup(job_id=spec.id)

    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.SUCCESS,
    )
    restic_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and c["args"][4].startswith("restic ")
        )
    ]
    testbase.assert_equal(len(restic_calls), 1)
    script = restic_calls[0]["args"][4]
    testbase.assert_true("check" in script)
    testbase.assert_true("--password-file" not in script)
    testbase.assert_equal(restic_calls[0]["stdin"], None)
    testbase.assert_equal(
        restic_calls[0]["env"],
        {"RESTIC_PASSWORD": "topsecret-passphrase"},
    )
    return


# ----------------------------------------------------------------------
# Cross-cutting invariants
# ----------------------------------------------------------------------


def test_writes_elevate():
    """
        Write verbs honour ``config.elevated=True``.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_robocopy()
    spec_path = _spec_path(job_id=spec.id)
    _seed_get_content(runner, path=spec_path, body=None)

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    manager.create_backup_job(spec=spec)

    set_content_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and "Set-Content" in c["args"][4]
        )
    ]
    testbase.assert_true(len(set_content_calls) >= 1)
    for call in set_content_calls:
        testbase.assert_equal(call["elevated"], True)
    return


def test_reads_never_elevate():
    """
        Spec read calls in ``list_backups`` never elevate.
        ``wbadmin get versions`` is a documented exception that
        elevates regardless.
    """
    runner = _MockCommandRunner()
    rc_spec = _make_spec_robocopy()
    _seed_get_childitem(
        runner,
        path=_DEFAULT_JOB_DIR,
        listing=["{}.json".format(rc_spec.id)],
    )
    _seed_get_content(
        runner,
        path=_spec_path(job_id=rc_spec.id),
        body=_serialise_spec(spec=rc_spec),
    )

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    manager.list_backups()

    # Since no WBADMIN spec was persisted, no elevated read
    # should have happened.
    for call in runner.calls:
        testbase.assert_equal(call["elevated"], False)
    return


def test_failed_command_surfaces_stderr():
    """
        FAILED results carry the captured stderr unchanged.
    """
    runner = _MockCommandRunner()
    spec = _make_spec_wbadmin()
    spec_path = _spec_path(job_id=spec.id)
    _seed_get_content(
        runner, path=spec_path, body=_serialise_spec(spec=spec),
    )
    runner.script_results["wbadmin start backup"] = RunResult(
        exit_code=1,
        stdout="",
        stderr=(
            "ERROR - Windows Server Backup is not installed."
        ),
    )

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.run_backup_now(job_id=spec.id)

    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.FAILED,
    )
    testbase.assert_equal(result.exit_code, 1)
    testbase.assert_true(
        result.stderr is not None
        and "not installed" in result.stderr,
    )
    return


def test_passphrase_redacted_when_restic_encrypted():
    """
        The persisted JSON replaces the plaintext passphrase
        with the redaction sentinel.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_restic_encrypted()
    spec_path = _spec_path(job_id=spec.id)
    _seed_get_content(runner, path=spec_path, body=None)

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.create_backup_job(spec=spec)

    testbase.assert_equal(
        result.status, WindowsBackupActionStatus.SUCCESS,
    )
    set_content_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and "Set-Content" in c["args"][4]
        )
    ]
    testbase.assert_equal(len(set_content_calls), 1)
    persisted_text = set_content_calls[0]["stdin"]
    testbase.assert_true(persisted_text is not None)
    testbase.assert_true(
        "topsecret-passphrase" not in persisted_text,
    )
    testbase.assert_true("***REDACTED***" in persisted_text)
    # And confirm the command field on the result also lacks it.
    for token in result.command:
        testbase.assert_true(
            "topsecret-passphrase" not in token,
        )
    return


def test_wbadmin_dispatch_for_wbadmin_kind():
    """
        Canonical WBADMIN dispatch test pinning the
        ``wbadmin start backup`` script body.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_wbadmin()
    spec_path = _spec_path(job_id=spec.id)
    _seed_get_content(
        runner, path=spec_path, body=_serialise_spec(spec=spec),
    )

    config = WindowsBackupManagerConfig(elevated=True)
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    manager.run_backup_now(job_id=spec.id)
    manager.verify_backup(job_id=spec.id)

    wb_calls = [
        c for c in runner.calls
        if (
            len(c["args"]) == 5
            and c["args"][4].startswith("wbadmin")
        )
    ]
    # One for run, one for verify.
    testbase.assert_equal(len(wb_calls), 2)
    return


def test_list_backups_query_error_when_get_childitem_fails_unexpectedly():
    """
        list_backups raises WindowsBackupQueryError on
        unexpected ``Get-ChildItem`` failure.
    """
    runner = _MockCommandRunner()
    prefix = (
        "Get-ChildItem -Path '{}' -Filter '*.json' -ErrorAction Stop"
    ).format(_DEFAULT_JOB_DIR)
    runner.script_results[prefix] = RunResult(
        exit_code=2,
        stdout="",
        stderr="Access is denied.",
    )

    manager = WindowsBackupRestoreManager(runner=runner)
    raised = False
    try:
        manager.list_backups()
    except WindowsBackupQueryError:
        raised = True
    testbase.assert_equal(raised, True)
    return


def test_action_result_carries_target_path():
    """
        Successful results populate the ``target_path`` field.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_robocopy()
    spec_path = _spec_path(job_id=spec.id)
    _seed_get_content(runner, path=spec_path, body=None)

    manager = WindowsBackupRestoreManager(
        runner=runner,
        config=WindowsBackupManagerConfig(elevated=True),
    )
    result = manager.create_backup_job(spec=spec)

    testbase.assert_equal(result.target_path, spec_path)
    testbase.assert_equal(result.job_id, spec.id)
    return


# ----------------------------------------------------------------------
# Regression tests: Mythos scan 2026-12
# ----------------------------------------------------------------------

def _run_robocopy_job(*, spec, default_result):
    """
        Persist ``spec`` in a fresh mock runner, run the job and
        return ``(result, runner)``.
    """
    runner = _MockCommandRunner()
    runner.default_result = default_result
    _seed_get_content(
        runner,
        path=_spec_path(job_id=spec.id),
        body=_serialise_spec(spec=spec),
    )
    manager = WindowsBackupRestoreManager(
        runner=runner, config=WindowsBackupManagerConfig(elevated=True),
    )
    result = manager.run_backup_now(job_id=spec.id)
    rtnval = (result, runner)
    return rtnval


def _robocopy_script(*, runner) -> str:
    """
        Return the single Robocopy script the runner received.
    """
    scripts = [
        c["args"][4] for c in runner.calls
        if len(c["args"]) == 5 and "Robocopy" in c["args"][4]
    ]
    testbase.assert_equal(len(scripts), 1)
    rtnval = scripts[0]
    return rtnval


def test_robocopy_exit_minus_one_is_not_success():
    """
        MYT-120: exit code -1 (the runner's code for a refused
        elevation or a timeout) is below Robocopy's 0..7 success
        range and must not be reported as SUCCESS.
    """
    result, _ = _run_robocopy_job(
        spec=_make_spec_robocopy(),
        default_result=RunResult(
            exit_code=-1, stdout="", stderr="elevation refused",
        ),
    )
    testbase.assert_equal(result.status, WindowsBackupActionStatus.FAILED)
    return


def test_robocopy_timed_out_is_not_success():
    """
        MYT-120: a timed-out run is not a success whatever its exit
        code is.
    """
    result, _ = _run_robocopy_job(
        spec=_make_spec_robocopy(),
        default_result=RunResult(
            exit_code=1, stdout="", stderr="", timed_out=True,
        ),
    )
    testbase.assert_true(
        result.status != WindowsBackupActionStatus.SUCCESS,
    )
    return


def test_robocopy_script_exits_with_highest_exit_code():
    """
        MYT-120: ``powershell.exe -Command`` only reports 0 / 1 unless
        the script exits explicitly, so the script tracks the highest
        Robocopy exit code and ends with ``exit $rc``.
    """
    _, runner = _run_robocopy_job(
        spec=_make_spec_robocopy(),
        default_result=RunResult(exit_code=1, stdout="", stderr=""),
    )
    script = _robocopy_script(runner=runner)
    testbase.assert_true(script.startswith("$rc = 0; "))
    testbase.assert_true(
        "if ($LASTEXITCODE -gt $rc) { $rc = $LASTEXITCODE }" in script,
    )
    testbase.assert_true(script.endswith("; exit $rc"))
    return


def test_robocopy_single_source_keeps_destination():
    """
        MYT-195: a job with one source mirrors it straight into the
        destination (layout unchanged).
    """
    _, runner = _run_robocopy_job(
        spec=_make_spec_robocopy(),
        default_result=RunResult(exit_code=1, stdout="", stderr=""),
    )
    script = _robocopy_script(runner=runner)
    testbase.assert_true(
        "Robocopy 'C:\\Users\\Public\\Documents' "
        "'D:\\Backups\\PublicDocs' /MIR" in script,
    )
    return


def test_robocopy_multiple_sources_get_separate_destinations():
    """
        MYT-195: ``/MIR`` purges whatever is not in the source, so two
        sources must not share one destination; each is mirrored into
        its own sub-directory.
    """
    spec = WindowsBackupJobSpec(
        id="two-sources",
        kind=WindowsBackupKind.ROBOCOPY,
        source_paths=["C:\\Data\\One", "C:\\Data\\Two"],
        destination="D:\\Backups\\Set",
    )
    _, runner = _run_robocopy_job(
        spec=spec,
        default_result=RunResult(exit_code=1, stdout="", stderr=""),
    )
    script = _robocopy_script(runner=runner)
    testbase.assert_true(
        "Robocopy 'C:\\Data\\One' 'D:\\Backups\\Set\\One' /MIR" in script,
    )
    testbase.assert_true(
        "Robocopy 'C:\\Data\\Two' 'D:\\Backups\\Set\\Two' /MIR" in script,
    )
    testbase.assert_true("'D:\\Backups\\Set' /MIR" not in script)
    return


def test_robocopy_paths_with_quote_are_escaped():
    """
        MYT-013: a path with an apostrophe is escaped inside the
        single-quoted Robocopy arguments.
    """
    spec = WindowsBackupJobSpec(
        id="quoted-path",
        kind=WindowsBackupKind.ROBOCOPY,
        source_paths=["C:\\Users\\O'Brien\\Docs"],
        destination="D:\\Backups\\Docs",
    )
    _, runner = _run_robocopy_job(
        spec=spec,
        default_result=RunResult(exit_code=1, stdout="", stderr=""),
    )
    script = _robocopy_script(runner=runner)
    testbase.assert_true("'C:\\Users\\O''Brien\\Docs'" in script)
    testbase.assert_true("O'Brien" not in script)
    return


def test_invalid_job_id_is_rejected():
    """
        MYT-013: a job id is used in file names and scripts; one that
        is not a plain identifier is refused before any command runs.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    manager = WindowsBackupRestoreManager(
        runner=runner, config=WindowsBackupManagerConfig(elevated=True),
    )
    result = manager.run_backup_now(job_id="x'; Remove-Item C:\\ -Recurse; '")
    testbase.assert_equal(result.status, WindowsBackupActionStatus.FAILED)
    testbase.assert_equal(result.detail, "invalid job id")
    testbase.assert_equal(len(runner.calls), 0)
    return


def _restic_calls(*, runner) -> list:
    """
        Return the recorded calls whose script starts with ``restic``.
    """
    rtnval = [
        c for c in runner.calls
        if len(c["args"]) == 5 and c["args"][4].startswith("restic ")
    ]
    return rtnval


def test_restic_runtime_passphrase_keyword_reaches_restic():
    """
        MYT-121: the persisted spec only holds the redaction sentinel;
        the passphrase given to the verb is what restic receives.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_restic_encrypted()
    persisted = _serialise_spec(spec=spec)
    testbase.assert_true("topsecret-passphrase" not in persisted)
    _seed_get_content(
        runner, path=_spec_path(job_id=spec.id), body=persisted,
    )
    manager = WindowsBackupRestoreManager(
        runner=runner, config=WindowsBackupManagerConfig(elevated=True),
    )
    result = manager.run_backup_now(
        job_id=spec.id, encryption_passphrase="runtime-secret",
    )
    testbase.assert_equal(result.status, WindowsBackupActionStatus.SUCCESS)
    calls = _restic_calls(runner=runner)
    testbase.assert_equal(len(calls), 1)
    testbase.assert_equal(
        calls[0]["env"], {"RESTIC_PASSWORD": "runtime-secret"},
    )
    testbase.assert_true("runtime-secret" not in calls[0]["args"][4])
    testbase.assert_equal(calls[0]["stdin"], None)
    return


def test_restic_runtime_passphrase_from_config():
    """
        MYT-121: without the keyword the passphrase is taken from
        ``config.encryption_passphrase``.
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_restic_encrypted()
    _seed_get_content(
        runner,
        path=_spec_path(job_id=spec.id),
        body=_serialise_spec(spec=spec),
    )
    config = WindowsBackupManagerConfig(
        elevated=True, encryption_passphrase="config-secret",
    )
    testbase.assert_true("config-secret" not in repr(config))
    manager = WindowsBackupRestoreManager(runner=runner, config=config)
    result = manager.verify_backup(job_id=spec.id)
    testbase.assert_equal(result.status, WindowsBackupActionStatus.SUCCESS)
    calls = _restic_calls(runner=runner)
    testbase.assert_equal(len(calls), 1)
    testbase.assert_equal(
        calls[0]["env"], {"RESTIC_PASSWORD": "config-secret"},
    )
    return


def test_restic_redacted_passphrase_without_runtime_value_fails_fast():
    """
        MYT-121: with only the sentinel available the verb fails with
        a reason and restic is not started (it would otherwise be fed
        the sentinel as the passphrase).
    """
    runner = _MockCommandRunner()
    runner.default_result = RunResult(exit_code=0, stdout="", stderr="")
    spec = _make_spec_restic_encrypted()
    _seed_get_content(
        runner,
        path=_spec_path(job_id=spec.id),
        body=_serialise_spec(spec=spec),
    )
    manager = WindowsBackupRestoreManager(
        runner=runner, config=WindowsBackupManagerConfig(elevated=True),
    )
    result = manager.run_backup_now(job_id=spec.id)
    testbase.assert_equal(result.status, WindowsBackupActionStatus.FAILED)
    testbase.assert_equal(result.detail, "encryption passphrase required")
    testbase.assert_equal(len(_restic_calls(runner=runner)), 0)
    return
