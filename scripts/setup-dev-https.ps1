<#
.SYNOPSIS
    Generates a local development TLS certificate (PKCS#12 keystore + .cer) with SANs for
    localhost, host.docker.internal, 127.0.0.1, and ::1, and optionally installs it in the
    Windows CurrentUser Trusted Root store so Chrome, Edge, and Windows Explorer WebClient
    trust https://localhost:8443 and https://localhost:8444 without warnings.
#>
param(
    [switch]$TrustInWindows,
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$certDir = Join-Path $env:USERPROFILE ".ecm-gateway-certs"
$p12File = Join-Path $certDir "ecm-gateway-dev.p12"
$cerFile = Join-Path $certDir "ecm-gateway-dev.cer"
$storePass = "ecm-dev-tls-changeit"

New-Item -ItemType Directory -Force -Path $certDir | Out-Null

$keytool = Get-Command keytool -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if (-not $keytool) {
    $javaExe = (Get-Command java).Source
    $keytool = Join-Path (Split-Path $javaExe -Parent) "keytool.exe"
}
if (-not (Test-Path $keytool)) {
    throw "keytool.exe not found next to java.exe"
}

if ($Force -or -not (Test-Path $p12File)) {
    if (Test-Path $p12File) { Remove-Item $p12File -Force }
    if (Test-Path $cerFile) { Remove-Item $cerFile -Force }

    & $keytool -genkeypair `
        -alias ecm-gateway-dev `
        -keyalg RSA `
        -keysize 2048 `
        -storetype PKCS12 `
        -keystore $p12File `
        -storepass $storePass `
        -keypass $storePass `
        -validity 825 `
        -dname "CN=localhost, OU=ECM Gateway Dev, O=LocalDev, C=NL" `
        -ext "SAN=DNS:localhost,DNS:host.docker.internal,IP:127.0.0.1,IP:::1" `
        -ext "KU=digitalSignature,keyEncipherment" `
        -ext "EKU=serverAuth" `
        -ext "BC=ca:true,pathlen:0"

    if ($LASTEXITCODE -ne 0) {
        throw "keytool -genkeypair failed with exit code $LASTEXITCODE"
    }

    & $keytool -exportcert `
        -alias ecm-gateway-dev `
        -keystore $p12File `
        -storetype PKCS12 `
        -storepass $storePass `
        -rfc `
        -file $cerFile

    if ($LASTEXITCODE -ne 0) {
        throw "keytool -exportcert failed with exit code $LASTEXITCODE"
    }
    Write-Host "Generated PKCS12 keystore: $p12File"
    Write-Host "Exported certificate:      $cerFile"
} else {
    Write-Host "Keystore already exists: $p12File (use -Force to regenerate)"
}

if ($TrustInWindows) {
    Import-Certificate -FilePath $cerFile -CertStoreLocation "Cert:\CurrentUser\Root" | Out-Null
    Write-Host "Trusted certificate in Windows CurrentUser\Root (Chrome & Edge)."
    try {
        Import-Certificate -FilePath $cerFile -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
        Write-Host "Trusted certificate in Windows LocalMachine\Root (Windows Explorer WebClient service)."
    } catch {
        Write-Warning "Could not add to LocalMachine\Root (run PowerShell as Administrator so Windows Explorer WebClient trusts https://localhost:8443)."
    }

    # Add https://localhost to Windows Trusted Sites (Zone 2) for MS Office & WebClient SSO
    $zoneKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\localhost"
    New-Item -Path $zoneKey -Force | Out-Null
    New-ItemProperty -Path $zoneKey -Name "https" -Value 2 -PropertyType DWord -Force | Out-Null
    Write-Host "Added https://localhost to Windows Trusted Sites (Zone 2)."
}
