<#
.SYNOPSIS
    Generates a local development TLS keystore (PKCS#12 + .cer), builds a combined JVM/Docker
    CA truststore (JDK cacerts + dev-CA + live MicroShift Keycloak & FileNet CPE certificates),
    and updates Docker host mappings in root `.env`.

.EXAMPLE
    .\scripts\setup-dev-https.ps1 -TrustInWindows
    .\scripts\setup-dev-https.ps1 -Force -TrustInWindows
    .\scripts\setup-dev-https.ps1 -LanIp <LAN_IP> -Force -TrustInWindows
#>
param(
    [switch]$TrustInWindows,
    [switch]$Force,
    [string]$LanIp = "",
    [switch]$SkipMicroShiftCaFetch
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$certDir = Join-Path $env:USERPROFILE ".ecm-gateway-certs"
$p12File = Join-Path $certDir "ecm-gateway-dev.p12"
$cerFile = Join-Path $certDir "ecm-gateway-dev.cer"
$trustP12File = Join-Path $certDir "ecm-gateway-truststore.p12"
$trustedCasPem = Join-Path $certDir "trusted-cas.pem"
$storePass = "ecm-dev-tls-changeit"

New-Item -ItemType Directory -Force -Path $certDir | Out-Null

function Find-Keytool {
    $cmd = Get-Command keytool -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $javaCmd = Get-Command java -ErrorAction SilentlyContinue
    if ($javaCmd) {
        $candidate = Join-Path (Split-Path $javaCmd.Source -Parent) "keytool.exe"
        if (Test-Path $candidate) { return $candidate }
    }
    throw "keytool.exe not found on PATH or next to java.exe"
}

function Find-OpenSsl {
    $cmd = Get-Command openssl -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        "C:\Program Files\OpenSSL-Win64\bin\openssl.exe",
        "C:\Program Files\Git\usr\bin\openssl.exe"
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) { return $c }
    }
    return $null
}

function Read-KeyValue([string]$filePath, [string]$key) {
    if (-not (Test-Path $filePath)) { return "" }
    foreach ($line in Get-Content $filePath) {
        if ($line -match "^\s*$([Regex]::Escape($key))\s*=\s*(.+?)\s*$") {
            return $Matches[1].Trim('"').Trim("'")
        }
    }
    return ""
}

function Set-DotEnvKeys([string]$envFile, [System.Collections.Specialized.OrderedDictionary]$updates) {
    $lines = New-Object System.Collections.Generic.List[string]
    if (Test-Path $envFile) {
        foreach ($l in Get-Content $envFile) { $lines.Add($l) }
    }
    foreach ($k in $updates.Keys) {
        $val = $updates[$k]
        $pattern = "^\s*$([Regex]::Escape($k))\s*="
        $updated = $false
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -match $pattern) {
                $lines[$i] = "$k=$val"
                $updated = $true
                break
            }
        }
        if (-not $updated) {
            $lines.Add("$k=$val")
        }
    }
    [System.IO.File]::WriteAllLines($envFile, $lines, (New-Object System.Text.UTF8Encoding($false)))
}

function Resolve-HostIpv4([string]$hostName) {
    if ([string]::IsNullOrWhiteSpace($hostName) -or $hostName -match 'example\.internal$') {
        return "127.0.0.1"
    }
    try {
        $addrs = [System.Net.Dns]::GetHostAddresses($hostName) |
            Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork }
        if ($addrs) {
            return ($addrs | Select-Object -First 1).IPAddressToString
        }
    } catch {
        Write-Warning "Could not resolve IPv4 for '$hostName': $($_.Exception.Message)"
    }
    return "127.0.0.1"
}

function Fetch-TlsCertChainPem([string]$opensslExe, [string]$hostName, [int]$port) {
    if ([string]::IsNullOrWhiteSpace($opensslExe) -or [string]::IsNullOrWhiteSpace($hostName) -or $hostName -match 'example\.internal$') {
        return @()
    }
    try {
        $sClientOut = "" | & $opensslExe s_client -showcerts -servername $hostName -connect "${hostName}:${port}" 2>$null
        $matches = [Regex]::Matches(($sClientOut -join "`n"), "-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----")
        $result = @()
        foreach ($m in $matches) { $result += $m.Value.Trim() }
        return $result
    } catch {
        Write-Warning "Could not fetch TLS certificate chain from ${hostName}:${port}: $($_.Exception.Message)"
        return @()
    }
}

$keytool = Find-Keytool
$jdkHome = Split-Path (Split-Path $keytool -Parent) -Parent
$jdkCacerts = Join-Path $jdkHome "lib\security\cacerts"
$openssl = Find-OpenSsl

# 1. Generate or reuse local dev server keystore (with container & optional LAN SANs)
$sanList = @(
    "DNS:localhost",
    "DNS:host.docker.internal",
    "DNS:ecm-gateway-online",
    "DNS:ecm-admin-portal",
    "IP:127.0.0.1",
    "IP:::1"
)
if (-not [string]::IsNullOrWhiteSpace($LanIp)) {
    $sanList += "IP:$($LanIp.Trim())"
}
$sanExt = "SAN=" + ($sanList -join ",")

if ($Force -or -not (Test-Path $p12File) -or -not (Test-Path $cerFile)) {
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
        -ext $sanExt `
        -ext "KU=digitalSignature,keyEncipherment,keyCertSign" `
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
    Write-Host "Generated PKCS12 keystore: $p12File" -ForegroundColor Green
    Write-Host "Exported dev certificate:  $cerFile" -ForegroundColor Green
} else {
    Write-Host "Keystore already exists:   $p12File (use -Force to regenerate with updated SANs)" -ForegroundColor Cyan
}

# 2. Discover MicroShift Keycloak & FileNet endpoints from root .env and filenet.properties
$rootEnv = Join-Path $repoRoot ".env"
$fnProps = if (-not [string]::IsNullOrWhiteSpace($env:FN_CONFIG_FILE) -and (Test-Path $env:FN_CONFIG_FILE)) {
    $env:FN_CONFIG_FILE
} else {
    Join-Path $repoRoot "filenet.properties"
}
$kcIssuer = Read-KeyValue $rootEnv "_DEV_WOPI_OIDC_ISSUER"
if ([string]::IsNullOrWhiteSpace($kcIssuer)) { $kcIssuer = Read-KeyValue $rootEnv "WOPI_OIDC_ISSUER" }
$fnEnv = Read-KeyValue $rootEnv "_DEV_GATEWAY_FILENET_ENV"
if ([string]::IsNullOrWhiteSpace($fnEnv)) { $fnEnv = "T1" }
$fnUri = Read-KeyValue $fnProps "env.$fnEnv.uri"
if ([string]::IsNullOrWhiteSpace($fnUri)) { $fnUri = Read-KeyValue $fnProps "fn.uri" }
if ([string]::IsNullOrWhiteSpace($fnUri)) { $fnUri = [Environment]::GetEnvironmentVariable("FN_${fnEnv}_URI") }
if ([string]::IsNullOrWhiteSpace($fnUri)) { $fnUri = $env:FN_URI }

$kcHost = "keycloak.example.internal"; $kcPort = 443
if (-not [string]::IsNullOrWhiteSpace($kcIssuer)) {
    try {
        $u = [Uri]$kcIssuer
        if ($u.Host) { $kcHost = $u.Host }
        if ($u.Port -gt 0) { $kcPort = $u.Port }
    } catch {}
}

$fnHost = "fncm.example.internal"; $fnPort = 443
if (-not [string]::IsNullOrWhiteSpace($fnUri)) {
    try {
        $u = [Uri]$fnUri
        if ($u.Host) { $fnHost = $u.Host }
        if ($u.Port -gt 0) { $fnPort = $u.Port }
    } catch {}
}

$kcIp = Resolve-HostIpv4 $kcHost
$fnIp = Resolve-HostIpv4 $fnHost

# 3. Build combined dev truststore (JDK cacerts + dev-CA + live MicroShift cert chains)
Write-Host "Building combined dev truststore: $trustP12File" -ForegroundColor Cyan
if (Test-Path $trustP12File) { Remove-Item $trustP12File -Force }

if (Test-Path $jdkCacerts) {
    & $keytool -importkeystore `
        -srckeystore $jdkCacerts `
        -srcstorepass changeit `
        -destkeystore $trustP12File `
        -deststoretype PKCS12 `
        -deststorepass $storePass `
        -noprompt 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Could not import JDK cacerts from $jdkCacerts; creating truststore with dev/lab certs only."
        if (Test-Path $trustP12File) { Remove-Item $trustP12File -Force }
    }
}

& $keytool -importcert -noprompt `
    -alias ecm-gateway-dev-ca `
    -file $cerFile `
    -keystore $trustP12File `
    -storetype PKCS12 `
    -storepass $storePass 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "Failed to import ecm-gateway-dev.cer into $trustP12File"
}

$pemBundle = New-Object System.Collections.Generic.List[string]
$seenPems = New-Object System.Collections.Generic.HashSet[string]
$devCerRaw = (Get-Content $cerFile -Raw).Trim()
if ($seenPems.Add($devCerRaw)) { $pemBundle.Add($devCerRaw) }

if (-not $SkipMicroShiftCaFetch) {
    if ($null -eq $openssl) {
        Write-Warning "OpenSSL not found; skipping live MicroShift TLS certificate fetch for Docker truststore."
    } else {
        $targets = @(
            @{ Name = "keycloak"; Host = $kcHost; Port = $kcPort },
            @{ Name = "filenet";  Host = $fnHost; Port = $fnPort }
        )
        $certIndex = 0
        foreach ($t in $targets) {
            if ($t.Host -match 'example\.internal$') { continue }
            $chain = Fetch-TlsCertChainPem $openssl $t.Host $t.Port
            if ($chain.Count -gt 0) {
                Write-Host "  Imported $($chain.Count) certificate(s) from $($t.Host):$($t.Port) into dev truststore." -ForegroundColor Green
                foreach ($pem in $chain) {
                    if ($seenPems.Add($pem)) {
                        $pemBundle.Add($pem)
                        $tmpPem = Join-Path $env:TEMP "ecm-ca-import-$certIndex.pem"
                        [System.IO.File]::WriteAllText($tmpPem, $pem + "`n", (New-Object System.Text.UTF8Encoding($false)))
                        try {
                            & $keytool -importcert -noprompt `
                                -alias "microshift-$($t.Name)-$certIndex" `
                                -file $tmpPem `
                                -keystore $trustP12File `
                                -storetype PKCS12 `
                                -storepass $storePass 2>$null
                        } finally {
                            Remove-Item $tmpPem -Force -ErrorAction SilentlyContinue
                        }
                        $certIndex++
                    }
                }
            }
        }
    }
}

[System.IO.File]::WriteAllText($trustedCasPem, (($pemBundle -join "`n`n") + "`n"), (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Wrote PEM trust bundle:    $trustedCasPem" -ForegroundColor Green

# 4. Keep root .env in sync with cert directory and MicroShift IPv4 extra_hosts (if .env exists)
if (Test-Path $rootEnv) {
    $envUpdates = [ordered]@{
        "ECM_CERTS_DIR"             = $certDir.Replace('\', '/')
        "ECM_TLS_KEYSTORE_PASSWORD" = $storePass
        "KEYCLOAK_HOST"             = $kcHost
        "KEYCLOAK_HOST_IP"          = $kcIp
        "FILENET_HOST"              = $fnHost
        "FILENET_HOST_IP"           = $fnIp
    }
    Set-DotEnvKeys $rootEnv $envUpdates
    Write-Host "Updated Docker TLS & MicroShift host mappings in root .env ($kcHost -> $kcIp, $fnHost -> $fnIp)." -ForegroundColor Cyan
}

# 5. Optional Windows Trust Store & Trusted Sites (Zone 2) for Chrome, Edge, MS Office & Windows WebClient
if ($TrustInWindows) {
    Import-Certificate -FilePath $cerFile -CertStoreLocation "Cert:\CurrentUser\Root" | Out-Null
    Write-Host "Trusted certificate in Windows CurrentUser\Root (Chrome & Edge)." -ForegroundColor Green
    try {
        Import-Certificate -FilePath $cerFile -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
        Write-Host "Trusted certificate in Windows LocalMachine\Root (Windows Explorer WebClient service)." -ForegroundColor Green
    } catch {
        Write-Warning "Could not add to LocalMachine\Root (run PowerShell as Administrator so Windows Explorer WebClient trusts https://localhost:8443)."
    }

    # Add https://localhost to Windows Trusted Sites (Zone 2) for MS Office & WebClient SSO
    $zoneKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings\ZoneMap\Domains\localhost"
    New-Item -Path $zoneKey -Force | Out-Null
    New-ItemProperty -Path $zoneKey -Name "https" -Value 2 -PropertyType DWord -Force | Out-Null
    Write-Host "Added https://localhost to Windows Trusted Sites (Zone 2)." -ForegroundColor Green
}
