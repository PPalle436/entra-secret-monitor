<#
.SYNOPSIS
  Reports Microsoft Entra ID app secrets and certificates expiring within a window,
  correlated with recent service principal sign in activity.
.EXAMPLE
  .\Get-ExpiringEntraSecrets.ps1 -DaysAhead 30 -OutputCsv report.csv
#>
[CmdletBinding()]
param(
  [int]$DaysAhead = 30,
  [string]$OutputCsv,
  [switch]$Json
)
$ErrorActionPreference = 'Stop'
if (-not (Get-MgContext)) { throw "Connect first: Connect-MgGraph -Scopes Application.Read.All,AuditLog.Read.All" }
$now = Get-Date
$cutoff = $now.AddDays($DaysAhead)

# Last sign in per credential KeyId, last 30 days (beta property)
$lastUse = @{}
try {
  $since = $now.AddDays(-30).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  $logs = Invoke-MgGraphRequest -Method GET -Uri "https://graph.microsoft.com/beta/auditLogs/signIns?`$filter=createdDateTime ge $since and signInEventTypes/any(t:t eq 'servicePrincipal')&`$select=createdDateTime,servicePrincipalCredentialKeyId,appDisplayName&`$top=999"
  foreach ($l in $logs.value) {
    $k = $l.servicePrincipalCredentialKeyId
    if ($k -and (-not $lastUse.ContainsKey($k) -or $l.createdDateTime -gt $lastUse[$k])) { $lastUse[$k] = $l.createdDateTime }
  }
} catch { Write-Warning "Sign in correlation unavailable: $($_.Exception.Message)" }

$apps = Get-MgApplication -All -Property Id,AppId,DisplayName,PasswordCredentials,KeyCredentials
$rows = foreach ($app in $apps) {
  foreach ($c in @($app.PasswordCredentials) + @($app.KeyCredentials)) {
    if (-not $c.EndDateTime -or $c.EndDateTime -gt $cutoff) { continue }
    $days = [math]::Round(($c.EndDateTime - $now).TotalDays)
    [pscustomobject]@{
      AppName = $app.DisplayName; AppId = $app.AppId
      CredentialType = if ($c -is [Microsoft.Graph.PowerShell.Models.MicrosoftGraphKeyCredential]) {'Certificate'} else {'Secret'}
      KeyId = $c.KeyId; Expires = $c.EndDateTime; DaysLeft = $days
      Status = if ($days -lt 0) {'EXPIRED'} elseif ($days -le 7) {'CRITICAL'} else {'Expiring'}
      LastUsed = if ($lastUse.ContainsKey([string]$c.KeyId)) { $lastUse[[string]$c.KeyId] } else { 'Not in last 30 days' }
    }
  }
}
$rows = $rows | Sort-Object DaysLeft
if ($Json) { $rows | ConvertTo-Json -Depth 4 }
elseif ($OutputCsv) { $rows | Export-Csv $OutputCsv -NoTypeInformation; Write-Host "Wrote $($rows.Count) rows to $OutputCsv" }
else { $rows | Format-Table -AutoSize }
