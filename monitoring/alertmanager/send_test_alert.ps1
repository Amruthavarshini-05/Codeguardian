# Sends a test alert to Alertmanager, which forwards it to Slack within about 30 seconds.
#   powershell -ExecutionPolicy Bypass -File monitoring\alertmanager\send_test_alert.ps1
param([string]$Url = "http://localhost:9093")
$now = (Get-Date).ToUniversalTime()
$alert = @(@{
    labels      = @{ alertname = "CodeGuardianTestAlert"; severity = "warning"; service = "test" }
    annotations = @{ summary = "Test alert from CodeGuardian AI"; description = "If you can read this in Slack, alerting works." }
    startsAt    = $now.ToString("o")
    endsAt      = $now.AddMinutes(5).ToString("o")
})
Invoke-RestMethod -Method Post -Uri "$Url/api/v2/alerts" -ContentType "application/json" -Body (ConvertTo-Json -InputObject $alert -Depth 5)
Write-Host "Test alert sent to $Url - check your Slack channel in about 30 seconds."
