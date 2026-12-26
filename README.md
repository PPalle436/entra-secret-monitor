# Entra Secret Monitor

Find expiring Microsoft Entra ID app secrets and certificates before they break production, and see which ones are actually in use.

## Why
Expired client secrets are a silent outage: an integration works until midnight, then fails. Most tenants have hundreds of app registrations and no owner who remembers the expiry date. This tool scans every app registration, flags credentials expiring inside a window you choose, and correlates each credential with recent service principal sign in activity so you can tell a live production secret from dead weight.

## What it does
- Lists all app registrations and their password and key credentials
- Flags expired, expiring in 7 days, and expiring in 30 days
- Correlates each credential KeyId with service principal sign in logs (beta `servicePrincipalCredentialKeyId`) to show last used, or "Not in last 30 days"
- Outputs a clean table, CSV, or JSON for ticketing and alerting
- Read only: it never creates, rotates, or deletes credentials

## Usage
```powershell
Connect-MgGraph -Scopes "Application.Read.All","AuditLog.Read.All"
.\Get-ExpiringEntraSecrets.ps1 -DaysAhead 30 -OutputCsv report.csv
```

## Sample output
See `sample-output.csv` for a report generated from synthetic data.

## Permissions
Microsoft Graph delegated or application permissions: `Application.Read.All`, `AuditLog.Read.All` for sign in correlation.

## Background
Built from identity operations work administering a hybrid Active Directory and Entra ID environment, where credential lifecycle management was manual and reactive. This makes it proactive.
