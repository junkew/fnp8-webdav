<#
.SYNOPSIS
    Central Developer & Handover CLI for ECM Gateway (`fnp8-webdav`).
    Standardizes onboarding, health checks, hybrid & Docker startup, builds, image handover,
    and Windows WebDAV cache cleanup.

.EXAMPLE
    .\scripts\dev.ps1 doctor
    .\scripts\dev.ps1 init
    .\scripts\dev.ps1 up
    .\scripts\dev.ps1 up -Mode docker -Build
    .\scripts\dev.ps1 up -Backend filesystem -UsePostgres
    .\scripts\dev.ps1 up -Profiles search,quality -NoLaunchApps
    .\scripts\dev.ps1 verify
    .\scripts\dev.ps1 dav-reset
    .\scripts\dev.ps1 export-images
    .\scripts\dev.ps1 import-images
    .\scripts\dev.ps1 push-images -Registry registry.example.internal/ecm -Tag 0.1.0
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet("help", "init", "doctor", "up", "down", "restart", "status", "verify", "dav-reset", "linux-test", "export-images", "import-images", "push-images")]
    [string]$Command = "help",

    [ValidateSet("dev", "docker")]
    [string]$Mode = "dev",

    [ValidateSet("", "filenet", "filesystem", "memory")]
    [string]$Backend = "",

    [string[]]$Profiles = @(),
    [switch]$UsePostgres,
    [switch]$Build,
    [switch]$RebuildCore,
    [switch]$NoLaunchApps,
    [switch]$DebugPorts,
    [switch]$All,
    [switch]$IncludeVolumes,
    [switch]$Quick,
    [switch]$SkipBuild,
    [string]$OutputDir = "dist-images",
    [string]$Archive = "dist-images/ecm-gateway-images.tar.gz",
    [string]$Registry = "",
    [string]$Tag = "local",
    [string]$User = "jdoe",
    [string]$Token = "",
    [int]$SizeMb = 55,
    [int]$ChunkMb = 5,
    [int]$Parallel = 1,
    [switch]$Keep
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $repoRoot

$certDir = Join-Path $env:USERPROFILE ".ecm-gateway-certs"
$devKeystore = Join-Path $certDir "ecm-gateway-dev.p12"
$devCer = Join-Path $certDir "ecm-gateway-dev.cer"
$devTruststore = Join-Path $certDir "ecm-gateway-truststore.p12"
$jaceJarPath = Join-Path $repoRoot "local-repo\com\ibm\filenet\jace\5.7.0\jace-5.7.0.jar"
$l10nJarPath = Join-Path $repoRoot "local-repo\com\ibm\filenet\p8cel10n\5.7.0\p8cel10n-5.7.0.jar"

function Write-Section([string]$title) {
    Write-Host ""
    Write-Host "=== $title ===" -ForegroundColor Cyan
}

function Write-Ok([string]$msg)   { Write-Host "  [OK]   $msg" -ForegroundColor Green }
function Write-Warn([string]$msg) { Write-Host "  [WARN] $msg" -ForegroundColor Yellow }
function Write-Fail([string]$msg) { Write-Host "  [FAIL] $msg" -ForegroundColor Red }

function Read-DotEnvMap([string]$path) {
    $map = [ordered]@{}
    if (-not (Test-Path $path)) { return $map }
    foreach ($line in Get-Content $path) {
        if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {
            $map[$Matches[1]] = $Matches[2].Trim()
        }
    }
    return $map
}

function Normalize-Profiles([string[]]$raw) {
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($item in $raw) {
        foreach ($part in ($item -split ',')) {
            $p = $part.Trim().ToLowerInvariant()
            if (-not [string]::IsNullOrWhiteSpace($p) -and -not $out.Contains($p)) {
                $out.Add($p)
            }
        }
    }
    return $out
}

function Invoke-Compose([string[]]$profileList, [string[]]$composeArgs) {
    $args = New-Object System.Collections.Generic.List[string]
    $args.Add("compose")
    foreach ($p in $profileList) {
        $args.Add("--profile")
        $args.Add($p)
    }
    foreach ($a in $composeArgs) { $args.Add($a) }
    & docker @args
    if ($LASTEXITCODE -ne 0) {
        throw "docker $($args -join ' ') failed with exit code $LASTEXITCODE"
    }
}

function Test-CoreRebuildNeeded {
    $coreTarget = Join-Path $repoRoot "ecm-gateway-core\target"
    $coreJar = Get-ChildItem -Path $coreTarget -Filter "ecm-gateway-core-*.jar" -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notmatch 'sources|javadoc|tests' } |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if (-not $coreJar) { return $true }
    $newestSrc = Get-ChildItem -Path (Join-Path $repoRoot "ecm-gateway-core\src\main") -Recurse -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending |
        Select-Object -First 1
    if ($newestSrc -and $newestSrc.LastWriteTime -gt $coreJar.LastWriteTime) { return $true }
    $pomTime = (Get-Item (Join-Path $repoRoot "ecm-gateway-core\pom.xml")).LastWriteTime
    return ($pomTime -gt $coreJar.LastWriteTime)
}

function Test-HttpsHealth([string]$url) {
    $curlExe = Get-Command curl.exe -ErrorAction SilentlyContinue
    if ($curlExe) {
        try {
            $code = (& $curlExe.Source -sk --max-time 3 -o NUL -w "%{http_code}" $url 2>$null)
            return ($code -match '^2\d\d$')
        } catch {
            return $false
        }
    }
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12
        $res = Invoke-WebRequest -Uri $url -TimeoutSec 3 -UseBasicParsing -ErrorAction Stop
        return ($res.StatusCode -ge 200 -and $res.StatusCode -lt 300)
    } catch {
        return $false
    }
}

function Test-TcpPort([string]$hostName, [int]$port) {
    if ([string]::IsNullOrWhiteSpace($hostName) -or $hostName -match 'example\.internal$') { return $null }
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect($hostName, $port, $null, $null)
        $connected = $iar.AsyncWaitHandle.WaitOne(2000, $false)
        if ($connected) {
            $client.EndConnect($iar)
            $client.Close()
            return $true
        }
        $client.Close()
        return $false
    } catch {
        return $false
    }
}

function Show-UrlDirectory {
    Write-Section "Local URLs & Endpoints"
    Write-Host "  Admin Portal & Dev Cheatsheet : https://localhost:8444/#dev-help" -ForegroundColor Green
    Write-Host "  WebDAV HTTPS Root             : https://localhost:8443/"
    Write-Host "  Windows Explorer UNC          : \\localhost@SSL@8443\DavWWWRoot\"
    Write-Host "  WOPI / Collabora & Mapregels  : https://localhost:8443/wopi/ui"
    Write-Host "  REST v1 Info / OpenAPI        : https://localhost:8443/api/v1/info  |  /api/v1/openapi.json"
    Write-Host "  OData / MS Graph Files        : https://localhost:8443/graph/v1.0/drives/default/root/children"
    Write-Host "  SharePoint Compat API         : https://localhost:8443/_api/web/GetFolderByServerRelativeUrl('/')/Files"
    Write-Host "  Quarkus Dev UI / Health       : https://localhost:8443/q/dev-ui  |  /q/health/ready"
    Write-Host "  Grafana / Loki Logs           : http://localhost:3000  (admin / admin)"
    Write-Host "  Collabora Online (CODE)       : http://localhost:9980"
    Write-Host "  OpenSearch Dashboards / API   : https://localhost:5601  |  https://localhost:9200  (--profile search)"
    Write-Host "  SonarQube Community           : http://localhost:9000  (--profile quality)"
}

function Show-Help {
    Write-Host "ECM Gateway Developer CLI (scripts/dev.ps1)" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Commands:" -ForegroundColor Yellow
    Write-Host "  init             First-time setup (.env, filenet.properties, dev HTTPS certs & truststore)"
    Write-Host "  doctor           Verify Java, Docker, FileNet JARs, TLS certs, MicroShift connectivity & ports"
    Write-Host "  up               Start stack (default: hybrid dev infra + host gateway/portal)"
    Write-Host "                   Flags: -Mode dev|docker  -Backend filenet|filesystem|memory  -UsePostgres"
    Write-Host "                          -Profiles search,quality,db  -Build  -RebuildCore  -NoLaunchApps  -DebugPorts"
    Write-Host "  down             Stop Docker Compose services (use -All to stop all profiles)"
    Write-Host "  restart          Restart Docker Compose services (for host dev, re-run 'up')"
    Write-Host "  status           Show running containers, live health checks, and URL cheatsheet"
    Write-Host "  verify           Run React build + full Maven quality gate (use -Quick for mvnw test only)"
    Write-Host "  dav-reset        Clear Windows WebDAV mappings (net use), cached credentials & WebClient cache"
    Write-Host "  linux-test       Run Linux Bash WebDAV verification & 55 MiB/5 MiB chunked benchmark in Linux container"
    Write-Host "                   Flags: -User jdoe  -Token ecm_dav_... (or env ECM_WEBDAV_TOKEN)  -SizeMb 55  -ChunkMb 5  -Parallel 1"
    Write-Host "  export-images    Build & export gateway + portal Docker images to .tar.gz for testers"
    Write-Host "  import-images    Load exported .tar.gz Docker images (no Jace.jar or Maven needed)"
    Write-Host "  push-images      Tag & push gateway + portal images to -Registry <host/org> -Tag <tag>"
    Show-UrlDirectory
}

switch ($Command) {
    "help" {
        Show-Help
    }

    "init" {
        Write-Section "Initializing ECM Gateway local workspace"
        $rootEnv = Join-Path $repoRoot ".env"
        if (-not (Test-Path $rootEnv)) {
            Copy-Item (Join-Path $repoRoot ".env.example") $rootEnv
            Write-Ok "Created root .env from .env.example (edit with your Keycloak/OIDC details)."
        } else {
            Write-Ok "Root .env already exists."
        }

        $fnProps = Join-Path $repoRoot "filenet.properties"
        if (-not (Test-Path $fnProps)) {
            Copy-Item (Join-Path $repoRoot "filenet.properties.example") $fnProps
            Write-Ok "Created filenet.properties from filenet.properties.example."
        } else {
            Write-Ok "filenet.properties already exists."
        }

        New-Item -ItemType Directory -Force -Path (Join-Path $repoRoot "sandbox-data") | Out-Null
        New-Item -ItemType Directory -Force -Path (Join-Path $repoRoot "sandbox-state") | Out-Null
        Write-Ok "Ensured sandbox-data/ and sandbox-state/ directories exist."

        & (Join-Path $PSScriptRoot "setup-dev-https.ps1") -TrustInWindows

        if ((Test-Path $jaceJarPath) -and (Test-Path $l10nJarPath)) {
            Write-Ok "IBM FileNet P8 5.7 JARs found in local-repo/."
        } else {
            Write-Warn "IBM FileNet JARs not found yet in local-repo/."
            Write-Host "    Developers: run .\scripts\install-filenet-jars.ps1 -SourceDir '<path-to-ceclient-lib>'" -ForegroundColor Yellow
            Write-Host "    Testers:    run .\scripts\dev.ps1 import-images -Archive '<path-to-ecm-gateway-images.tar.gz>'" -ForegroundColor Yellow
        }
        Show-UrlDirectory
    }

    "doctor" {
        Write-Section "Toolchain & Runtime"
        $javaCmd = Get-Command java -ErrorAction SilentlyContinue
        if ($javaCmd) {
            $jVer = (& java -version 2>&1 | Select-Object -First 1)
            Write-Ok "Java: $jVer"
        } else {
            Write-Warn "Java not found on PATH (only required for host dev; not needed for '-Mode docker' with prebuilt images)."
        }

        $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
        if ($nodeCmd) {
            Write-Ok "Node.js: $(& node -v)"
        } else {
            Write-Warn "Node.js not found on PATH (optional; Admin Portal Docker build bundles Node 22)."
        }

        $dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
        if ($dockerCmd) {
            $dcVer = (& docker compose version 2>&1)
            Write-Ok "Docker Compose: $dcVer"
        } else {
            Write-Fail "Docker CLI not found on PATH."
        }

        $ocCmd = Get-Command oc -ErrorAction SilentlyContinue
        if ($ocCmd) { Write-Ok "OpenShift CLI (oc): $($ocCmd.Source)" } else { Write-Warn "OpenShift CLI (oc) not found (optional, only for Kustomize validation)." }

        Write-Section "Repository Config & IBM FileNet JARs"
        if (Test-Path (Join-Path $repoRoot ".env")) { Write-Ok "Root .env present" } else { Write-Fail "Missing root .env (run: .\scripts\dev.ps1 init)" }
        if (Test-Path (Join-Path $repoRoot "ecm-gateway-online\.env")) { Write-Warn "Legacy ecm-gateway-online\.env still exists; consolidate into root .env and remove it." }
        if (Test-Path (Join-Path $repoRoot ".env.opensearch")) { Write-Warn "Legacy .env.opensearch still exists; variables now belong in root .env." }
        if (Test-Path (Join-Path $repoRoot "filenet.properties")) {
            Write-Ok "Root filenet.properties present"
        } elseif ($env:FN_CONFIG_FILE -and (Test-Path $env:FN_CONFIG_FILE)) {
            Write-Ok "FN_CONFIG_FILE present: $env:FN_CONFIG_FILE"
        } elseif (-not [string]::IsNullOrWhiteSpace($env:FN_URI)) {
            Write-Ok "FileNet configured via environment variables (FN_URI)"
        } else {
            Write-Warn "No root filenet.properties or FN_URI found (only required for FileNet backend or --profile app mount)."
        }

        if ((Test-Path $jaceJarPath) -and (Test-Path $l10nJarPath)) {
            Write-Ok "IBM FileNet JARs installed in local-repo/"
        } else {
            Write-Warn "Missing Jace.jar / p8cel10n.jar in local-repo/ (run .\scripts\install-filenet-jars.ps1 or import prebuilt Docker images)."
        }

        Write-Section "TLS Keystore, Truststore & Windows Trust"
        if (Test-Path $devKeystore) { Write-Ok "Dev keystore: $devKeystore" } else { Write-Fail "Missing $devKeystore (run .\scripts\setup-dev-https.ps1 -TrustInWindows)" }
        if (Test-Path $devTruststore) { Write-Ok "Combined dev truststore: $devTruststore" } else { Write-Warn "Missing $devTruststore (run .\scripts\setup-dev-https.ps1)" }
        if (Test-Path $devCer) {
            $cer = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $devCer
            $sanText = ($cer.Extensions | Where-Object { $_.Oid.Value -eq "2.5.29.17" } | ForEach-Object { $_.Format($false) }) -join " "
            if ($sanText -match "ecm-gateway-online") {
                Write-Ok "Dev cert SANs include container hostnames (localhost, host.docker.internal, ecm-gateway-online)"
            } else {
                Write-Warn "Dev cert predates container SANs (ecm-gateway-online). Run '.\scripts\setup-dev-https.ps1 -Force -TrustInWindows' in Admin PowerShell before using '-Mode docker'."
            }
            $inUser = Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Thumbprint -eq $cer.Thumbprint }
            $inMachine = Get-ChildItem Cert:\LocalMachine\Root -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $cer.Thumbprint }
            if ($inUser) { Write-Ok "Dev cert trusted in CurrentUser\Root (Chrome/Edge)" } else { Write-Warn "Dev cert NOT in CurrentUser\Root" }
            if ($inMachine) { Write-Ok "Dev cert trusted in LocalMachine\Root (Windows Explorer WebClient)" } else { Write-Warn "Dev cert NOT in LocalMachine\Root (run setup-dev-https.ps1 -TrustInWindows as Admin)" }
        }

        Write-Section "MicroShift & Live Service Probes"
        $envMap = Read-DotEnvMap (Join-Path $repoRoot ".env")
        $kcHost = $envMap["KEYCLOAK_HOST"]
        $fnHost = $envMap["FILENET_HOST"]
        $kcReach = Test-TcpPort $kcHost 443
        if ($null -eq $kcReach) { Write-Warn "KEYCLOAK_HOST not configured (placeholder)" }
        elseif ($kcReach) { Write-Ok "Keycloak reachable: https://${kcHost}:443" }
        else { Write-Warn "Keycloak NOT reachable on ${kcHost}:443 (is MicroShift running?)" }

        $fnReach = Test-TcpPort $fnHost 443
        if ($null -eq $fnReach) { Write-Warn "FILENET_HOST not configured (placeholder)" }
        elseif ($fnReach) { Write-Ok "FileNet CPE reachable: https://${fnHost}:443" }
        else { Write-Warn "FileNet CPE NOT reachable on ${fnHost}:443" }

        if (Test-HttpsHealth "https://localhost:8443/q/health/ready") { Write-Ok "ecm-gateway-online READY at https://localhost:8443" } else { Write-Warn "ecm-gateway-online not running on :8443" }
        if (Test-HttpsHealth "https://localhost:8444/q/health/ready") { Write-Ok "ecm-admin-portal READY at https://localhost:8444" } else { Write-Warn "ecm-admin-portal not running on :8444" }
    }

    "up" {
        $activeProfiles = Normalize-Profiles $Profiles
        if ($UsePostgres -and -not $activeProfiles.Contains("db")) {
            $activeProfiles.Add("db")
        }

        if ($Mode -eq "docker") {
            if (-not $activeProfiles.Contains("app")) { $activeProfiles.Add("app") }
            New-Item -ItemType Directory -Force -Path (Join-Path $repoRoot "sandbox-data") | Out-Null
            New-Item -ItemType Directory -Force -Path (Join-Path $repoRoot "sandbox-state") | Out-Null
            $fnProps = Join-Path $repoRoot "filenet.properties"
            if (-not (Test-Path $fnProps -PathType Leaf)) {
                if (Test-Path $fnProps -PathType Container) {
                    throw "filenet.properties is a directory! Remove it and copy filenet.properties.example to filenet.properties."
                }
                Copy-Item (Join-Path $repoRoot "filenet.properties.example") $fnProps
                Write-Warn "Created placeholder filenet.properties from example so Docker bind mount succeeds."
            }
            if (-not [string]::IsNullOrWhiteSpace($Backend)) { $env:_DEV_GATEWAY_BACKEND = $Backend }
            if ($UsePostgres) { $env:_DEV_GATEWAY_STATE_BACKEND = "postgresql" }

            Write-Section "Starting Docker Compose stack (profiles: $($activeProfiles -join ', '))"
            $upArgs = @("up", "-d")
            if ($Build) { $upArgs += "--build" }
            Invoke-Compose $activeProfiles $upArgs
            Show-UrlDirectory
        } else {
            Write-Section "Starting Docker Compose dev infrastructure"
            $infraProfiles = New-Object System.Collections.Generic.List[string]
            foreach ($p in $activeProfiles) {
                if ($p -ne "app") { $infraProfiles.Add($p) }
            }
            Invoke-Compose $infraProfiles @("up", "-d")

            if ($NoLaunchApps) {
                Write-Ok "Docker infrastructure is up (-NoLaunchApps specified; skipped launching host Quarkus processes)."
                Show-UrlDirectory
                break
            }

            if ($RebuildCore -or (Test-CoreRebuildNeeded)) {
                Write-Section "Building ecm-gateway-core (detected newer sources or -RebuildCore)"
                & .\mvnw.cmd -pl ecm-gateway-core install -DskipTests -q
                if ($LASTEXITCODE -ne 0) { throw "Failed building ecm-gateway-core" }
                Write-Ok "ecm-gateway-core installed to local Maven repository."
            }

            $envMap = Read-DotEnvMap (Join-Path $repoRoot ".env")
            $gwArgs = New-Object System.Collections.Generic.List[string]
            $gwArgs.Add("-pl")
            $gwArgs.Add("ecm-gateway-online")
            $gwArgs.Add("quarkus:dev")
            $gwArgs.Add('"-Dquarkus.console.enabled=false"')
            if ($DebugPorts) { $gwArgs.Add('"-Ddebug=5005"') }
            if (-not [string]::IsNullOrWhiteSpace($Backend)) {
                $gwArgs.Add("`"-Dgateway.backend=$Backend`"")
            }
            if ($UsePostgres) {
                $dbName = if ($envMap["ECM_DB_NAME"]) { $envMap["ECM_DB_NAME"] } else { "ecmgateway" }
                $dbUser = if ($envMap["ECM_DB_USER"]) { $envMap["ECM_DB_USER"] } else { "ecmgateway" }
                $dbPass = if ($envMap["ECM_DB_PASSWORD"]) { $envMap["ECM_DB_PASSWORD"] } else { "ecm-dev-pg-changeit" }
                $gwArgs.Add('"-Dgateway.state.backend=postgresql"')
                $gwArgs.Add("`"-Dgateway.state.postgres.jdbc-url=jdbc:postgresql://localhost:5432/$dbName`"")
                $gwArgs.Add("`"-Dgateway.state.postgres.username=$dbUser`"")
                $gwArgs.Add("`"-Dgateway.state.postgres.password=$dbPass`"")
            }
            if (Test-Path $devTruststore) {
                $tsPath = $devTruststore.Replace('\', '/')
                $tsPass = if ($envMap["ECM_TLS_KEYSTORE_PASSWORD"]) { $envMap["ECM_TLS_KEYSTORE_PASSWORD"] } else { "ecm-dev-tls-changeit" }
                $gwArgs.Add("`"-Djvm.args=-Djavax.net.ssl.trustStore=$tsPath -Djavax.net.ssl.trustStorePassword=$tsPass -Djavax.net.ssl.trustStoreType=PKCS12`"")
            } else {
                $gwArgs.Add('"-Djvm.args=-Djavax.net.ssl.trustStore=NONE -Djavax.net.ssl.trustStoreType=Windows-ROOT"')
            }

            $portalArgs = @("-pl", "ecm-admin-portal", "quarkus:dev", '"-Dquarkus.console.enabled=false"')
            if ($DebugPorts) { $portalArgs += '"-Ddebug=5006"' }

            Write-Section "Launching host Quarkus dev servers in separate windows"
            $gwCmd = "Set-Location '$repoRoot'; .\mvnw.cmd $($gwArgs -join ' ')"
            $portalCmd = "Set-Location '$repoRoot'; .\mvnw.cmd $($portalArgs -join ' ')"
            Start-Process powershell -ArgumentList "-NoExit", "-Command", $gwCmd
            Start-Process powershell -ArgumentList "-NoExit", "-Command", $portalCmd
            Write-Ok "Started ecm-gateway-online (:8443) and ecm-admin-portal (:8444) in dedicated PowerShell windows."
            Show-UrlDirectory
        }
    }

    "down" {
        $activeProfiles = Normalize-Profiles $Profiles
        if ($All) {
            $activeProfiles = New-Object System.Collections.Generic.List[string]
            foreach ($p in @("app", "search", "quality", "db")) { $activeProfiles.Add($p) }
        }
        $downArgs = @("down")
        if ($IncludeVolumes) {
            Write-Warn "Stopping stack AND removing named Docker volumes..."
            $downArgs += "-v"
        }
        Invoke-Compose $activeProfiles $downArgs
        Write-Ok "Docker Compose services stopped."
    }

    "restart" {
        $activeProfiles = Normalize-Profiles $Profiles
        Invoke-Compose $activeProfiles @("up", "-d", "--force-recreate")
        Write-Ok "Docker Compose services recreated and running."
    }

    "status" {
        Write-Section "Docker Compose Containers"
        & docker compose --profile app --profile search --profile quality --profile db ps
        Write-Section "Live Endpoint Health"
        if (Test-HttpsHealth "https://localhost:8443/q/health/ready") { Write-Ok "ecm-gateway-online (:8443) UP" } else { Write-Warn "ecm-gateway-online (:8443) DOWN" }
        if (Test-HttpsHealth "https://localhost:8444/q/health/ready") { Write-Ok "ecm-admin-portal   (:8444) UP" } else { Write-Warn "ecm-admin-portal   (:8444) DOWN" }
        Show-UrlDirectory
    }

    "verify" {
        if ($Quick) {
            Write-Section "Quick Verification (Checkstyle + Unit/Integration Tests)"
            & .\mvnw.cmd test
            if ($LASTEXITCODE -ne 0) { throw "mvnw test failed" }
        } else {
            $npmCmd = Get-Command npm -ErrorAction SilentlyContinue
            if ($npmCmd) {
                Write-Section "Building Admin Portal React/TypeScript UI"
                Push-Location (Join-Path $repoRoot "ecm-admin-portal\src\main\webui")
                try {
                    & npm run build
                    if ($LASTEXITCODE -ne 0) { throw "Admin Portal UI build failed" }
                } finally {
                    Pop-Location
                }
            }
            Write-Section "Full Quality Gate (Checkstyle + Tests + JaCoCo + SpotBugs + CycloneDX SBOM)"
            & .\mvnw.cmd verify -Pquality
            if ($LASTEXITCODE -ne 0) { throw "mvnw verify -Pquality failed" }
        }
        Write-Ok "Verification succeeded!"
    }

    "dav-reset" {
        Write-Section "Clearing Windows WebDAV connections & cached credentials"
        Write-Host "Current network connections:" -ForegroundColor Gray
        & net use
        & net use * /delete /y 2>$null
        Write-Ok "Cleared active net use / UNC mappings."

        $creds = & cmdkey /list 2>$null | Select-String -Pattern "Target:.*(localhost|127\.0\.0\.1)"
        if ($creds) {
            foreach ($line in $creds) {
                $target = ($line.ToString() -replace '^\s*Target:\s*', '').Trim()
                if ($target) {
                    & cmdkey /delete:$target | Out-Null
                    Write-Ok "Deleted Windows Credential Manager entry: $target"
                }
            }
        } else {
            Write-Ok "No localhost/127.0.0.1 entries found in Windows Credential Manager."
        }

        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if ($isAdmin) {
            Restart-Service WebClient -Force
            Write-Ok "Restarted Windows WebClient (MRxDAV) service."
        } else {
            Write-Warn "Not running as Administrator — skipped 'Restart-Service WebClient -Force'."
            Write-Host "    If Windows Explorer / net use reports Error 67 or Error 1219 on localhost:" -ForegroundColor Yellow
            Write-Host "      1) Preferred: run 'Restart-Service WebClient -Force' in an Administrator PowerShell" -ForegroundColor White
            Write-Host "      2) Instant workaround (no Admin): use https://127.0.0.1:8443 instead of https://localhost:8443" -ForegroundColor White
        }
    }

    "linux-test" {
        $effectiveToken = if (-not [string]::IsNullOrWhiteSpace($Token)) { $Token } else { $env:ECM_WEBDAV_TOKEN }
        if ([string]::IsNullOrWhiteSpace($effectiveToken)) {
            $sec = Read-Host "Paste ECM Ghost Token (ecm_dav_... from https://localhost:8444/#dev-help) for '$User'" -AsSecureString
            $effectiveToken = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec))
        }
        if ([string]::IsNullOrWhiteSpace($effectiveToken)) {
            throw "No token provided. Get a 51-char ecm_dav_... Ghost Token from https://localhost:8444/#dev-help"
        }
        Write-Section "Running Linux WebDAV Bash Suite in container (${SizeMb} MiB in ${ChunkMb} MiB chunks, parallel=${Parallel})"
        $scriptDirUnix = (Join-Path $repoRoot "scripts").Replace('\', '/')
        $certDirUnix = $certDir.Replace('\', '/')
        $dockerArgs = @(
            "run", "--rm",
            "--entrypoint", "bash",
            "--add-host=host.docker.internal:host-gateway",
            "-e", "ECM_WEBDAV_TOKEN=$effectiveToken",
            "-v", "${scriptDirUnix}:/work/scripts:ro",
            "-v", "${certDirUnix}:/work/certs:ro",
            "grafana/otel-lgtm:0.44.0",
            "/work/scripts/test-webdav-linux.sh",
            "--base-url", "https://host.docker.internal:8443",
            "--user", $User,
            "--ca-cert", "/work/certs/ecm-gateway-dev.cer",
            "--size-mb", "$SizeMb",
            "--chunk-mb", "$ChunkMb",
            "--parallel", "$Parallel"
        )
        if ($Keep) { $dockerArgs += "--keep" }
        & docker @dockerArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Linux WebDAV test suite failed with exit code $LASTEXITCODE"
        }
    }

    "export-images" {
        $outPath = Join-Path $repoRoot $OutputDir
        New-Item -ItemType Directory -Force -Path $outPath | Out-Null
        if (-not $SkipBuild) {
            Write-Section "Building multi-stage Docker images (ecm-gateway-online & ecm-admin-portal)"
            Invoke-Compose @("app") @("build")
        }
        $tarFile = Join-Path $outPath "ecm-gateway-images.tar"
        $gzFile = Join-Path $outPath "ecm-gateway-images.tar.gz"
        Write-Section "Exporting Docker images to $gzFile"
        & docker save -o $tarFile ecm-gateway-online:local ecm-admin-portal:local
        if ($LASTEXITCODE -ne 0) { throw "docker save failed" }

        $inStream = [System.IO.File]::OpenRead($tarFile)
        $outStream = [System.IO.File]::Create($gzFile)
        $gzip = New-Object System.IO.Compression.GZipStream($outStream, [System.IO.Compression.CompressionLevel]::Optimal)
        try {
            $inStream.CopyTo($gzip)
        } finally {
            $gzip.Dispose()
            $outStream.Dispose()
            $inStream.Dispose()
            Remove-Item $tarFile -Force -ErrorAction SilentlyContinue
        }

        $readmePath = Join-Path $outPath "README-LOAD.txt"
        $sizeMb = [Math]::Round((Get-Item $gzFile).Length / 1MB, 1)
        Set-Content -Path $readmePath -Encoding UTF8 -Value @"
ECM Gateway Offline Docker Image Bundle ($sizeMb MB)
====================================================
No Java, Maven, Node.js, or IBM FileNet Jace.jar required on the target machine.

1. Run once:
   .\scripts\dev.ps1 init
2. Load images:
   .\scripts\dev.ps1 import-images -Archive "$OutputDir/ecm-gateway-images.tar.gz"
3. Start the full HTTPS stack (Gateway :8443 + Admin Portal :8444 + Collabora :9980 + Grafana/Loki :3000):
   .\scripts\dev.ps1 up -Mode docker
"@
        Write-Ok "Exported $gzFile ($sizeMb MB) + $readmePath"
    }

    "import-images" {
        $archivePath = if ([System.IO.Path]::IsPathRooted($Archive)) { $Archive } else { Join-Path $repoRoot $Archive }
        if (-not (Test-Path $archivePath -PathType Leaf)) {
            throw "Image archive not found: $archivePath"
        }
        Write-Section "Importing Docker images from $archivePath"
        if ($archivePath.EndsWith(".gz", [System.StringComparison]::OrdinalIgnoreCase)) {
            $tmpTar = Join-Path $env:TEMP ("ecm-images-" + [Guid]::NewGuid().ToString("N") + ".tar")
            $inStream = [System.IO.File]::OpenRead($archivePath)
            $gzip = New-Object System.IO.Compression.GZipStream($inStream, [System.IO.Compression.CompressionMode]::Decompress)
            $outStream = [System.IO.File]::Create($tmpTar)
            try {
                $gzip.CopyTo($outStream)
            } finally {
                $outStream.Dispose()
                $gzip.Dispose()
                $inStream.Dispose()
            }
            try {
                & docker load -i $tmpTar
                if ($LASTEXITCODE -ne 0) { throw "docker load failed" }
            } finally {
                Remove-Item $tmpTar -Force -ErrorAction SilentlyContinue
            }
        } else {
            & docker load -i $archivePath
            if ($LASTEXITCODE -ne 0) { throw "docker load failed" }
        }
        Write-Ok "Images loaded. Start with: .\scripts\dev.ps1 up -Mode docker"
    }

    "push-images" {
        if ([string]::IsNullOrWhiteSpace($Registry)) {
            throw "Specify -Registry (e.g. .\scripts\dev.ps1 push-images -Registry registry.example.internal/ecm -Tag 0.1.0)"
        }
        $reg = $Registry.TrimEnd('/')
        if (-not $SkipBuild) {
            Write-Section "Building multi-stage Docker images"
            Invoke-Compose @("app") @("build")
        }
        foreach ($img in @("ecm-gateway-online", "ecm-admin-portal")) {
            $remote = "${reg}/${img}:${Tag}"
            Write-Host "  Tagging & pushing $remote ..." -ForegroundColor Cyan
            & docker tag "${img}:local" $remote
            if ($LASTEXITCODE -ne 0) { throw "docker tag failed for $img" }
            & docker push $remote
            if ($LASTEXITCODE -ne 0) { throw "docker push failed for $remote" }
            Write-Ok "Pushed $remote"
        }
    }
}
