# Run elevated after editing paths. The task runs as the account supplied below.
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$Python,
    [string]$App = 'C:\ThreadCast\threadcast.pyz',
    [string]$Config = 'C:\ProgramData\ThreadCast\threadcast.ini',
    [string]$TaskName = 'ThreadCast'
)
$ErrorActionPreference = 'Stop'
foreach ($Path in @($Python, $App, $Config)) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Missing file: $Path" }
    if ($Path.Contains('"')) { throw 'Paths cannot contain a double quote' }
}
$Action = New-ScheduledTaskAction -Execute $Python -Argument ('"{0}" --config "{1}"' -f $App, $Config) -WorkingDirectory (Split-Path $App)
$Trigger = New-ScheduledTaskTrigger -AtStartup
$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
if ($PSCmdlet.ShouldProcess($TaskName, 'Register startup task')) {
    $Credential = Get-Credential -Message 'ThreadCast service account (requires Log on as a batch job)'
    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Settings $Settings -User $Credential.UserName -Password ($Credential.GetNetworkCredential().Password)
}
