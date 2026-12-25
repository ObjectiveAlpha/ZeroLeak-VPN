"""Start with Windows through the Task Scheduler.

A normal autostart entry cannot start a program with administrator rights without asking
every time; a scheduled task can.
"""

from __future__ import annotations

import sys
from pathlib import Path

from ..constants import APP_DIR_NAME
from ..errors import UserError
from ..paths import EXE_DIR, IS_FROZEN
from .shell import powershell_steps, quote

_TASK_NAME = APP_DIR_NAME

_ENABLE = r"""
Step 'Create task' {
    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $action = New-ScheduledTaskAction -Execute @@PROGRAM@@ -Argument @@ARGUMENTS@@ -WorkingDirectory @@FOLDER@@
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
    $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName @@TASK@@ -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force
}
"""
_DISABLE = r"""
Step 'Remove task' {
    Get-ScheduledTask -TaskName @@TASK@@ -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false
}
"""


def set_enabled(enabled: bool) -> None:
    arguments = "--minimized" if IS_FROZEN else f'"{Path(sys.argv[0]).resolve()}" --minimized'
    script = (
        (_ENABLE if enabled else _DISABLE)
        .replace("@@PROGRAM@@", quote(sys.executable))
        .replace("@@ARGUMENTS@@", quote(arguments))
        .replace("@@FOLDER@@", quote(str(EXE_DIR)))
        .replace("@@TASK@@", quote(_TASK_NAME))
    )
    errors = powershell_steps(script, label="start with Windows")
    if errors:
        raise UserError("Windows did not accept the autostart task: " + "; ".join(errors), "autostart")
