<#
.SYNOPSIS
    Prepares TLS certificates (PKCS#8 PEM), Keycloak/MicroShift CA trust bundle, rendered OpenSearch
    Security OIDC configs, and updates the OpenSearch variables in root `.env` for
    `docker compose --profile search up -d`.

.EXAMPLE
    .\scripts\setup-opensearch.ps1 -ClientSecret "<keycloak-opensearch-client-secret>" -TrustInWindows
    .\scripts\setup-opensearch.ps1 -KeycloakIssuer "https://keycloak.example.internal/realms/master" -ClientId "opensearch-dashboards" -ClientSecret "<secret>"
#>
param(
    [string]$KeycloakIssuer = "",
    [string]$ClientId = "opensearch-dashboards",
    [string]$ClientSecret = "",
    [string]$AdminPassword = "",
    [string]$CertsDir = (Join-Path $HOME ".ecm-gateway-certs\opensearch"),
    [switch]$ForceCerts,
    [switch]$TrustInWindows
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$rootEnvFile = Join-Path $repoRoot ".env"
$legacyEnvFile = Join-Path $repoRoot ".env.opensearch"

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
    throw "OpenSSL not found on PATH or standard Windows install locations. Please install OpenSSL or Git for Windows."
}

function Read-DotEnvValue([string]$filePath, [string]$key) {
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

function New-RandomStrongPassword([int]$length = 24) {
    $chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_"
    $bytes = New-Object byte[] $length
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $pw = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
    return "Ecm1@" + $pw
}

$openssl = Find-OpenSsl
Write-Host "[1/5] Using OpenSSL: $openssl" -ForegroundColor Cyan

# Auto-detect Keycloak issuer from root .env (fallback to legacy module .env if present)
if ([string]::IsNullOrWhiteSpace($KeycloakIssuer)) {
    $KeycloakIssuer = Read-DotEnvValue $rootEnvFile "_DEV_WOPI_OIDC_ISSUER"
}
if ([string]::IsNullOrWhiteSpace($KeycloakIssuer)) {
    $KeycloakIssuer = Read-DotEnvValue $rootEnvFile "WOPI_OIDC_ISSUER"
}
if ([string]::IsNullOrWhiteSpace($KeycloakIssuer)) {
    $KeycloakIssuer = Read-DotEnvValue (Join-Path $repoRoot "ecm-gateway-online\.env") "_DEV_WOPI_OIDC_ISSUER"
}
if ([string]::IsNullOrWhiteSpace($KeycloakIssuer)) {
    $KeycloakIssuer = Read-Host "Keycloak Realm Issuer URL (e.g. https://keycloak.example.internal/realms/master)"
}
$KeycloakIssuer = $KeycloakIssuer.Trim().TrimEnd('/')
$discoveryUrl = "$KeycloakIssuer/.well-known/openid-configuration"
$kcUri = [Uri]$KeycloakIssuer
$kcHost = $kcUri.Host
$kcPort = if ($kcUri.Port -gt 0) { $kcUri.Port } else { 443 }

if ([string]::IsNullOrWhiteSpace($ClientSecret)) {
    $existingSecret = Read-DotEnvValue $rootEnvFile "KEYCLOAK_OPENSEARCH_CLIENT_SECRET"
    if ([string]::IsNullOrWhiteSpace($existingSecret) -or $existingSecret -eq "replace-via-setup-opensearch") {
        $existingSecret = Read-DotEnvValue $legacyEnvFile "KEYCLOAK_OPENSEARCH_CLIENT_SECRET"
    }
    if (-not [string]::IsNullOrWhiteSpace($existingSecret) -and $existingSecret -ne "PENDING_KEYCLOAK_CLIENT_SECRET" -and $existingSecret -ne "replace-via-setup-opensearch") {
        $ClientSecret = $existingSecret
    } else {
        $sec = Read-Host "Keycloak client secret for '$ClientId'" -AsSecureString
        $ClientSecret = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
    }
}

if ([string]::IsNullOrWhiteSpace($AdminPassword)) {
    $existingAdminPw = Read-DotEnvValue $rootEnvFile "OPENSEARCH_ADMIN_PASSWORD"
    if ([string]::IsNullOrWhiteSpace($existingAdminPw) -or $existingAdminPw -eq "replace-via-setup-opensearch") {
        $existingAdminPw = Read-DotEnvValue $legacyEnvFile "OPENSEARCH_ADMIN_PASSWORD"
    }
    $AdminPassword = if (-not [string]::IsNullOrWhiteSpace($existingAdminPw) -and $existingAdminPw -ne "replace-via-setup-opensearch") {
        $existingAdminPw
    } else {
        New-RandomStrongPassword 20
    }
}

$cookiePw = Read-DotEnvValue $rootEnvFile "DASHBOARDS_COOKIE_PASSWORD"
if ([string]::IsNullOrWhiteSpace($cookiePw) -or $cookiePw -eq "replace-via-setup-opensearch") {
    $cookiePw = Read-DotEnvValue $legacyEnvFile "DASHBOARDS_COOKIE_PASSWORD"
}
if ([string]::IsNullOrWhiteSpace($cookiePw) -or $cookiePw -eq "replace-via-setup-opensearch") {
    $cookiePw = New-RandomStrongPassword 36
}

# Resolve Keycloak IPv4 on Windows host so Docker extra_hosts can reach MicroShift even if host is only in Windows hosts file
$kcIp = ""
try {
    $addrs = [System.Net.Dns]::GetHostAddresses($kcHost) | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork }
    if ($addrs) { $kcIp = ($addrs | Select-Object -First 1).IPAddressToString }
} catch {
    Write-Warning "Could not resolve IPv4 for '$kcHost': $($_.Exception.Message)"
}
if ([string]::IsNullOrWhiteSpace($kcIp)) {
    $kcIp = "127.0.0.1"
    Write-Warning "Falling back to KEYCLOAK_HOST_IP=127.0.0.1; update root .env if Keycloak runs on another IP."
}
Write-Host "    Keycloak host: $kcHost -> $kcIp (port $kcPort)"

# Prepare cert output directories outside the git repo
New-Item -ItemType Directory -Path $CertsDir -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $CertsDir "security") -Force | Out-Null

$rootCaPem = Join-Path $CertsDir "root-ca.pem"
$rootCaKey = Join-Path $CertsDir "root-ca-key.pem"

function New-SignedOpenSearchCert([string]$name, [string]$subject, [string]$san) {
    $keyTemp = Join-Path $CertsDir "$name-key-temp.pem"
    $keyPkcs8 = Join-Path $CertsDir "$name-key.pem"
    $csr = Join-Path $CertsDir "$name.csr"
    $cert = Join-Path $CertsDir "$name.pem"
    $ext = Join-Path $CertsDir "$name.ext"

    & $openssl genrsa -out $keyTemp 2048 2>$null
    & $openssl pkcs8 -inform PEM -outform PEM -in $keyTemp -topk8 -nocrypt -v1 PBE-SHA1-3DES -out $keyPkcs8 2>$null
    & $openssl req -new -key $keyPkcs8 -subj $subject -out $csr 2>$null

    if ([string]::IsNullOrWhiteSpace($san)) {
        & $openssl x509 -req -in $csr -CA $rootCaPem -CAkey $rootCaKey -CAcreateserial -sha256 -out $cert -days 825 2>$null
    } else {
        Set-Content -Path $ext -Encoding Ascii -Value "subjectAltName=$san`nextendedKeyUsage=serverAuth,clientAuth"
        & $openssl x509 -req -in $csr -CA $rootCaPem -CAkey $rootCaKey -CAcreateserial -sha256 -out $cert -days 825 -extfile $ext 2>$null
        Remove-Item $ext -Force -ErrorAction SilentlyContinue
    }
    Remove-Item $keyTemp, $csr -Force -ErrorAction SilentlyContinue
}

if ($ForceCerts -or -not (Test-Path (Join-Path $CertsDir "node.pem"))) {
    Write-Host "[2/5] Generating Root CA + PKCS#8 TLS certs (node, admin, dashboards) in $CertsDir..." -ForegroundColor Cyan
    & $openssl genrsa -out $rootCaKey 2048 2>$null
    & $openssl req -new -x509 -sha256 -key $rootCaKey -subj "/O=Gateway/OU=ECM/CN=ECM-OpenSearch-Root-CA" -out $rootCaPem -days 1825 2>$null

    New-SignedOpenSearchCert "node" "/O=Gateway/OU=ECM/CN=opensearch" "DNS:opensearch,DNS:localhost,DNS:host.docker.internal,IP:127.0.0.1"
    New-SignedOpenSearchCert "admin" "/O=Gateway/OU=ECM/CN=admin" ""
    New-SignedOpenSearchCert "dashboards" "/O=Gateway/OU=ECM/CN=opensearch-dashboards" "DNS:opensearch-dashboards,DNS:localhost,IP:127.0.0.1"
} else {
    Write-Host "[2/5] Reusing existing OpenSearch TLS certificates in $CertsDir (use -ForceCerts to regenerate)." -ForegroundColor Cyan
}

# Fetch live Keycloak server certificate chain so OpenSearch & Dashboards verify Keycloak TLS cleanly
Write-Host "[3/5] Building trusted-cas.pem (Root CA + Keycloak TLS certificate chain from ${kcHost}:${kcPort})..." -ForegroundColor Cyan
$trustedCasPath = Join-Path $CertsDir "trusted-cas.pem"
$caContent = Get-Content $rootCaPem -Raw
try {
    $sClientOut = "" | & $openssl s_client -showcerts -servername $kcHost -connect "${kcHost}:${kcPort}" 2>$null
    $pemBlocks = [Regex]::Matches(($sClientOut -join "`n"), "-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----")
    if ($pemBlocks.Count -gt 0) {
        foreach ($m in $pemBlocks) {
            $caContent += "`n" + $m.Value + "`n"
        }
        Write-Host "    Added $($pemBlocks.Count) certificate(s) from ${kcHost}:${kcPort} to trusted-cas.pem." -ForegroundColor Green
    } else {
        Write-Warning "Could not fetch Keycloak certificate from ${kcHost}:${kcPort}; trusted-cas.pem contains only local Root CA."
    }
} catch {
    Write-Warning "Skipping Keycloak TLS cert fetch: $($_.Exception.Message)"
}
[System.IO.File]::WriteAllText($trustedCasPath, $caContent, (New-Object System.Text.UTF8Encoding($false)))

# Render security/config.yml and opensearch_dashboards.yml into $CertsDir (never into git repo!)
Write-Host "[4/5] Rendering OpenSearch OIDC config.yml and opensearch_dashboards.yml..." -ForegroundColor Cyan
$secTpl = Get-Content (Join-Path $repoRoot "deploy\opensearch\security\config.yml.template") -Raw
$secRendered = $secTpl.Replace('${KEYCLOAK_OIDC_DISCOVERY_URL}', $discoveryUrl)
[System.IO.File]::WriteAllText((Join-Path $CertsDir "security\config.yml"), $secRendered, (New-Object System.Text.UTF8Encoding($false)))

$dashTpl = Get-Content (Join-Path $repoRoot "deploy\opensearch\opensearch_dashboards.yml.template") -Raw
$dashRendered = $dashTpl.Replace('${KEYCLOAK_OIDC_DISCOVERY_URL}', $discoveryUrl)
$dashRendered = $dashRendered.Replace('${KEYCLOAK_CLIENT_ID}', $ClientId)
$dashRendered = $dashRendered.Replace('${KEYCLOAK_CLIENT_SECRET}', $ClientSecret)
$dashRendered = $dashRendered.Replace('${DASHBOARDS_COOKIE_PASSWORD}', $cookiePw)
[System.IO.File]::WriteAllText((Join-Path $CertsDir "opensearch_dashboards.yml"), $dashRendered, (New-Object System.Text.UTF8Encoding($false)))

# Update unified gitignored root .env for `docker compose --profile search up -d`
$dockerCertsDir = $CertsDir.Replace('\', '/')
$envUpdates = [ordered]@{
    "OPENSEARCH_CERTS_DIR"             = $dockerCertsDir
    "OPENSEARCH_ADMIN_PASSWORD"        = $AdminPassword
    "DASHBOARDS_COOKIE_PASSWORD"       = $cookiePw
    "KEYCLOAK_OPENSEARCH_CLIENT_SECRET" = $ClientSecret
    "KEYCLOAK_HOST"                    = $kcHost
    "KEYCLOAK_HOST_IP"                 = $kcIp
}
Set-DotEnvKeys $rootEnvFile $envUpdates

if ($TrustInWindows) {
    Write-Host "[5/5] Importing OpenSearch local Root CA into Windows CurrentUser\Root store..." -ForegroundColor Cyan
    try {
        Import-Certificate -FilePath $rootCaPem -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
        Write-Host "    Trusted ECM-OpenSearch-Root-CA in Windows CurrentUser\Root." -ForegroundColor Green
    } catch {
        Write-Warning "Could not import Root CA into Windows store: $($_.Exception.Message)"
    }
} else {
    Write-Host "[5/5] Done. (Tip: pass -TrustInWindows to trust https://localhost:5601 without browser warning.)" -ForegroundColor Cyan
}

Write-Host ""
Write-Host "OpenSearch setup complete (saved in root .env)!" -ForegroundColor Green
Write-Host "Next step:" -ForegroundColor Yellow
Write-Host "  docker compose --profile search up -d"
Write-Host "  (or: .\scripts\dev.ps1 up -Profiles search)"
Write-Host "Then open:" -ForegroundColor Yellow
Write-Host "  https://localhost:5601  (OpenSearch Dashboards -> Keycloak SSO with IBM ISVD groups)"
Write-Host "  https://localhost:9200  (OpenSearch REST API)"
