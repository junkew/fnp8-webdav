<#
.SYNOPSIS
    Installs proprietary IBM FileNet P8 5.7 client JARs (Jace.jar & p8cel10n.jar) into the
    gitignored local Maven repository (`local-repo/`) so Maven and multi-stage Docker builds
    can compile and package the ECM Gateway.

.EXAMPLE
    .\scripts\install-filenet-jars.ps1 -SourceDir "C:\IBM\FileNet\CEClient\lib"
    .\scripts\install-filenet-jars.ps1 -JaceJar "C:\path\Jace.jar" -P8Cel10nJar "C:\path\p8cel10n.jar"
#>
param(
    [string]$SourceDir = "",
    [string]$JaceJar = "",
    [string]$P8Cel10nJar = "",
    [string]$Version = "5.7.0",
    [switch]$Force
)

$ErrorActionPreference = "Stop"
$repoRoot = Split-Path -Parent $PSScriptRoot
$jaceDest = Join-Path $repoRoot "local-repo\com\ibm\filenet\jace\$Version\jace-$Version.jar"
$l10nDest = Join-Path $repoRoot "local-repo\com\ibm\filenet\p8cel10n\$Version\p8cel10n-$Version.jar"

function Find-JarInDir([string]$dir, [string[]]$patterns) {
    if ([string]::IsNullOrWhiteSpace($dir) -or -not (Test-Path $dir)) { return "" }
    foreach ($p in $patterns) {
        $match = Get-ChildItem -Path $dir -Recurse -File -Filter $p -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($match) { return $match.FullName }
    }
    return ""
}

function Assert-ValidJar([string]$path, [string]$label) {
    if ([string]::IsNullOrWhiteSpace($path) -or -not (Test-Path $path -PathType Leaf)) {
        throw "$label JAR not found: '$path'"
    }
    $fi = Get-Item $path
    if ($fi.Length -lt 10240) {
        throw "$label JAR looks too small ($($fi.Length) bytes): $path"
    }
    $fs = [System.IO.File]::OpenRead($path)
    try {
        $b1 = $fs.ReadByte()
        $b2 = $fs.ReadByte()
        if ($b1 -ne 0x50 -or $b2 -ne 0x4B) {
            throw "$label file is not a valid JAR/ZIP archive (missing PK header): $path"
        }
    } finally {
        $fs.Dispose()
    }
}

function Write-MinimalPom([string]$jarDest, [string]$artifactId, [string]$ver) {
    $pomPath = [System.IO.Path]::ChangeExtension($jarDest, ".pom")
    $pom = @"
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.ibm.filenet</groupId>
  <artifactId>$artifactId</artifactId>
  <version>$ver</version>
  <packaging>jar</packaging>
</project>
"@
    [System.IO.File]::WriteAllText($pomPath, $pom, (New-Object System.Text.UTF8Encoding($false)))
}

if ([string]::IsNullOrWhiteSpace($JaceJar) -and -not [string]::IsNullOrWhiteSpace($SourceDir)) {
    $JaceJar = Find-JarInDir $SourceDir @("Jace.jar", "jace-$Version.jar", "jace*.jar")
}
if ([string]::IsNullOrWhiteSpace($P8Cel10nJar) -and -not [string]::IsNullOrWhiteSpace($SourceDir)) {
    $P8Cel10nJar = Find-JarInDir $SourceDir @("p8cel10n.jar", "p8cel10n-$Version.jar", "p8cel10n*.jar")
}

if ([string]::IsNullOrWhiteSpace($JaceJar) -and (Test-Path $jaceDest) -and (Test-Path $l10nDest) -and -not $Force) {
    Write-Host "IBM FileNet JARs are already installed in local-repo/:" -ForegroundColor Green
    Write-Host "  - $jaceDest ($((Get-Item $jaceDest).Length) bytes)"
    Write-Host "  - $l10nDest ($((Get-Item $l10nDest).Length) bytes)"
    exit 0
}

if ([string]::IsNullOrWhiteSpace($JaceJar)) {
    $JaceJar = (Read-Host "Path to IBM FileNet Jace.jar").Trim('"')
}
if ([string]::IsNullOrWhiteSpace($P8Cel10nJar)) {
    $guessDir = Split-Path -Parent $JaceJar
    $guessed = Find-JarInDir $guessDir @("p8cel10n.jar", "p8cel10n*.jar")
    if ($guessed) {
        $P8Cel10nJar = $guessed
    } else {
        $P8Cel10nJar = (Read-Host "Path to IBM FileNet p8cel10n.jar").Trim('"')
    }
}

Assert-ValidJar $JaceJar "Jace"
Assert-ValidJar $P8Cel10nJar "p8cel10n"

New-Item -ItemType Directory -Force -Path (Split-Path -Parent $jaceDest) | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $l10nDest) | Out-Null

Copy-Item -Path $JaceJar -Destination $jaceDest -Force
Copy-Item -Path $P8Cel10nJar -Destination $l10nDest -Force
Write-MinimalPom $jaceDest "jace" $Version
Write-MinimalPom $l10nDest "p8cel10n" $Version

Write-Host "Installed IBM FileNet P8 $Version client JARs into local-repo/:" -ForegroundColor Green
Write-Host "  - $jaceDest ($((Get-Item $jaceDest).Length) bytes)"
Write-Host "  - $l10nDest ($((Get-Item $l10nDest).Length) bytes)"
Write-Host ""
Write-Host "Next steps:" -ForegroundColor Yellow
Write-Host "  .\scripts\dev.ps1 doctor"
Write-Host "  .\mvnw.cmd test"
