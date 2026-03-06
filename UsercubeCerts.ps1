<#
.SYNOPSIS
  Demande 2 FQDN, crée 2 certs auto-signés dans LocalMachine\My,
  puis configure les bindings IIS (HTTPS 443 SNI) sur 2 sites.

.PREREQUIS
  - PowerShell en Admin
  - IIS installé
  - Module WebAdministration dispo (IIS)
#>

[CmdletBinding()]
param(
  [int]$ValidYears = 3,

  # Noms des sites IIS (à adapter à ton naming)
  [string]$AgentSiteName   = "Agent",
  [string]$UsercubeSiteName = "Usercube",

  # Export PFX optionnel
  [switch]$ExportPfx,
  [string]$ExportFolder = "C:\Temp\certs",
  [SecureString]$PfxPassword
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Ensure-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p  = New-Object Security.Principal.WindowsPrincipal($id)
  if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Exécute ce script en PowerShell administrateur."
  }
}

function Ask-Fqdn {
  param(
    [string]$Prompt,
    [string]$Default
  )
  $v = Read-Host "$Prompt [$Default]"
  if ([string]::IsNullOrWhiteSpace($v)) { $v = $Default }
  $v = $v.Trim().ToLower()

  # Validation simple
  if ($v -notmatch '^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$') {
    throw "FQDN invalide: '$v'"
  }
  return $v
}

function New-WebSelfSignedCert {
  param(
    [Parameter(Mandatory=$true)][string]$DnsName,
    [Parameter(Mandatory=$true)][string]$FriendlyName,
    [int]$ValidYears = 3
  )

  $store = "Cert:\LocalMachine\My"
  $notAfter = (Get-Date).AddYears($ValidYears)

  $dns = @(
    $DnsName,
    ("*." + $DnsName),
    ("www." + $DnsName)
  ) | Select-Object -Unique

  $cert = New-SelfSignedCertificate `
    -Subject ("CN=" + $DnsName) `
    -DnsName $dns `
    -FriendlyName $FriendlyName `
    -CertStoreLocation $store `
    -KeyAlgorithm RSA `
    -KeyLength 2048 `
    -HashAlgorithm SHA256 `
    -KeyExportPolicy Exportable `
    -NotAfter $notAfter `
    -KeyUsage DigitalSignature, KeyEncipherment `
    -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.1")  # EKU: Server Authentication

  return $cert
}

function Export-CertToPfxSafe {
  param(
    [Parameter(Mandatory=$true)][string]$Thumbprint,
    [Parameter(Mandatory=$true)][string]$Path,
    [Parameter(Mandatory=$true)][SecureString]$Password
  )
  New-Item -ItemType Directory -Path (Split-Path $Path) -Force | Out-Null
  Export-PfxCertificate -Cert ("Cert:\LocalMachine\My\" + $Thumbprint) -FilePath $Path -Password $Password | Out-Null
}

function Ensure-IISHttpsBinding {
  param(
    [Parameter(Mandatory=$true)][string]$SiteName,
    [Parameter(Mandatory=$true)][string]$Fqdn,
    [Parameter(Mandatory=$true)][string]$Thumbprint
  )

  Import-Module WebAdministration -ErrorAction Stop

  # Si le site n'existe pas → proposer sélection manuelle
  if (-not (Test-Path "IIS:\Sites\$SiteName")) {

    Write-Warning "Le site IIS '$SiteName' est introuvable."

    $sites = Get-Website
    if (-not $sites) {
      throw "Aucun site IIS trouvé sur ce serveur."
    }

    Write-Host ""
    Write-Host "Sites IIS disponibles :" -ForegroundColor Cyan
    $i = 1
    foreach ($s in $sites) {
      Write-Host "$i) $($s.Name)"
      $i++
    }

    Write-Host ""
    $choice = Read-Host "Sélectionnez le numéro du site à utiliser"

    if ($choice -match '^\d+$' -and $choice -ge 1 -and $choice -le $sites.Count) {
      $SiteName = $sites[$choice - 1].Name
      Write-Host "Site sélectionné : $SiteName" -ForegroundColor Green
    }
    else {
      throw "Sélection invalide."
    }
  }

  # Création binding HTTPS (SNI)
  $existing = Get-WebBinding -Name $SiteName -Protocol "https" -ErrorAction SilentlyContinue |
              Where-Object { $_.bindingInformation -eq "*:443:$Fqdn" }

  if (-not $existing) {
    Write-Host "Création du binding HTTPS pour $Fqdn sur $SiteName"
    New-WebBinding -Name $SiteName -Protocol https -Port 443 -HostHeader $Fqdn -SslFlags 1 | Out-Null
  }

  # Association certificat
  $sslPath = "IIS:\SslBindings\0.0.0.0!443!$Fqdn"

  if (-not (Test-Path "Cert:\LocalMachine\My\$Thumbprint")) {
    throw "Certificat introuvable : $Thumbprint"
  }

  if (-not (Get-Item $sslPath -ErrorAction SilentlyContinue)) {
    New-Item $sslPath -Thumbprint $Thumbprint -SSLFlags 1 | Out-Null
  }
  else {
    Set-Item $sslPath -Thumbprint $Thumbprint -SSLFlags 1 | Out-Null
  }

  Write-Host "Binding HTTPS configuré pour $Fqdn" -ForegroundColor Green
}

try {
  Ensure-Admin

  # Demande interactive des FQDN
  $AgentFqdn    = Ask-Fqdn -Prompt "FQDN du site Agent"   -Default "agent.com"
  $UsercubeFqdn = Ask-Fqdn -Prompt "FQDN du site Usercube" -Default "usercube.com"

  Write-Host "Création des certificats (LocalMachine\My)..." -ForegroundColor Cyan
  $certAgent = New-WebSelfSignedCert -DnsName $AgentFqdn -FriendlyName "SelfSigned - $AgentFqdn" -ValidYears $ValidYears
  $certUcube = New-WebSelfSignedCert -DnsName $UsercubeFqdn -FriendlyName "SelfSigned - $UsercubeFqdn" -ValidYears $ValidYears

  Write-Host "OK certs:" -ForegroundColor Green
  Write-Host "- $AgentFqdn    -> $($certAgent.Thumbprint)"
  Write-Host "- $UsercubeFqdn -> $($certUcube.Thumbprint)"

  Write-Host "Configuration IIS (HTTPS 443 SNI)..." -ForegroundColor Cyan
  Ensure-IISHttpsBinding -SiteName $AgentSiteName   -Fqdn $AgentFqdn    -Thumbprint $certAgent.Thumbprint
  Ensure-IISHttpsBinding -SiteName $UsercubeSiteName -Fqdn $UsercubeFqdn -Thumbprint $certUcube.Thumbprint

  Write-Host "OK IIS bindings appliqués." -ForegroundColor Green

  if ($ExportPfx) {
    if (-not $PfxPassword) { throw "Pour -ExportPfx, passe -PfxPassword (Read-Host -AsSecureString)." }

    $pfx1 = Join-Path $ExportFolder ($AgentFqdn.Replace(".","_") + ".pfx")
    $pfx2 = Join-Path $ExportFolder ($UsercubeFqdn.Replace(".","_") + ".pfx")

    Export-CertToPfxSafe -Thumbprint $certAgent.Thumbprint -Path $pfx1 -Password $PfxPassword
    Export-CertToPfxSafe -Thumbprint $certUcube.Thumbprint -Path $pfx2 -Password $PfxPassword

    Write-Host "PFX exportés dans: $ExportFolder" -ForegroundColor Green
  }

  Write-Host ""
  Write-Host "Vérification rapide:" -ForegroundColor Cyan
  Import-Module WebAdministration
  Get-WebBinding -Name $AgentSiteName -Protocol https | Select-Object bindingInformation, sslFlags
  Get-WebBinding -Name $UsercubeSiteName -Protocol https | Select-Object bindingInformation, sslFlags
}
catch {
  Write-Error $_
  exit 1
}