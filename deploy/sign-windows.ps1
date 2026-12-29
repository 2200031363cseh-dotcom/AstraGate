# Signs AstraGate's Windows start files so the "unknown publisher" warning goes away.
# You need a code-signing certificate (.pfx file) from a certificate provider first.
# Usage (in PowerShell):
#   .\deploy\sign-windows.ps1 -Pfx "C:\path\to\cert.pfx" -Password "your-pfx-password"
param(
  [Parameter(Mandatory=$true)][string]$Pfx,
  [Parameter(Mandatory=$true)][string]$Password,
  [string]$TimestampUrl = "http://timestamp.digicert.com"
)
$files = @("start-windows.bat","test-windows.bat")   # add any .exe you build later
foreach ($f in $files) {
  if (Test-Path $f) {
    Write-Host "Signing $f ..."
    Set-AuthenticodeSignature -FilePath $f `
      -Certificate (Get-PfxCertificate -FilePath $Pfx) `
      -TimestampServer $TimestampUrl
  }
}
Write-Host "Done. Right-click a file > Properties > Digital Signatures to check."
