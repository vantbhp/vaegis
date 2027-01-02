<#
.SYNOPSIS
    VAegis Community CLI Installer for Windows 10/11 (x64).
.DESCRIPTION
    Supports verified online installation from https://github.com/vantbhp/vaegis-sec/releases/download
    with strict HTTPS + TLS 1.3/1.2 enforcement, Ed25519 SHA256SUMS.sig signature
    verification, and mandatory Get-FileHash SHA-256 verification, plus fully
    air-gapped offline installation via -FromFile <zip_or_exe> -Sha256 <hash>.
    Note: Sigstore Cosign keyless bundles (SHA256SUMS.sigstore.json) are also
    published on every release and can be independently verified via `cosign verify-blob`
    (see SECURITY.md for the exact `--cosign` / Cosign verification command).
    Installs vaegis.exe into $env:LOCALAPPDATA\VAegis\bin and safely updates
    the User PATH environment variable without duplicates.
.EXAMPLE
    .\install.ps1 -Version 1.0.0 -PubKeyPem .\vaegis-release-pub.pem
.EXAMPLE
    .\install.ps1 -FromFile .\vaegis-v1.0.0-x86_64-pc-windows-msvc.zip -Sha256 <64-char-hex>
#>
[CmdletBinding()]
param(
    [string]$Version = "1.0.0",
    [string]$BaseUrl = "https://github.com/vantbhp/vaegis-sec/releases/download",
    [string]$FromFile = "",
    [string]$Sha256 = "",
    [string]$PubKeyPem = "",
    [switch]$AllowUnsignedDev,
    [string]$InstallDir = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Embedded GA release signing public key (SPKI PEM, SHA-256: 80e4b44376b05db77d3c5235a4a3fa496fdaf45bf4f405ca01445f3b97daa5b9).
# Can be overridden via -PubKeyPem / $env:VAEGIS_RELEASE_PUBKEY_PEM.
$DefaultReleasePubKeyPem = if (-not [string]::IsNullOrWhiteSpace($env:VAEGIS_RELEASE_PUBKEY_PEM)) {
    $env:VAEGIS_RELEASE_PUBKEY_PEM
} else {
    @"
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAQqweXXN0KAA9QCT9uf8HnCM5t8UY9ccySdzDTTwT8Sg=
-----END PUBLIC KEY-----
"@
}

function Write-Log {
    param([string]$Message)
    Write-Host "[vaegis-install] $Message"
}

function Assert-HttpsUrl {
    param([Parameter(Mandatory = $true)][string]$Url)
    $uri = $null
    if (-not [Uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne "https") {
        throw "Refusing non-HTTPS download URL: '$Url' (only https:// URLs are permitted)."
    }
}

function Enable-StrictTls {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls13 -bor [Net.SecurityProtocolType]::Tls12
    } catch {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    }
}

function Normalize-Sha256 {
    param([string]$Hash)
    $clean = ($Hash -replace '\s+', '').ToLowerInvariant()
    if ($clean -notmatch '^[0-9a-f]{64}$') {
        throw "Invalid SHA-256 digest format (expected 64 hex characters): '$Hash'"
    }
    return $clean
}

function Assert-FileSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string]$ExpectedSha256
    )
    $expected = Normalize-Sha256 -Hash $ExpectedSha256
    $actual = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 verification FAILED for '$FilePath'. Expected: $expected | Actual: $actual"
    }
    Write-Log "SHA-256 verified OK ($actual)"
}

function Resolve-ReleasePubKeyFile {
    param(
        [Parameter(Mandatory = $true)][string]$OutFile
    )
    if (-not [string]::IsNullOrWhiteSpace($PubKeyPem)) {
        if ($PubKeyPem.Contains("BEGIN PUBLIC KEY")) {
            [System.IO.File]::WriteAllText($OutFile, $PubKeyPem, [System.Text.UTF8Encoding]::new($false))
            return $true
        }
        if (-not (Test-Path -LiteralPath $PubKeyPem -PathType Leaf)) {
            throw "Public key PEM file not found: $PubKeyPem"
        }
        Copy-Item -LiteralPath $PubKeyPem -Destination $OutFile -Force
        return $true
    }
    if (-not [string]::IsNullOrWhiteSpace($DefaultReleasePubKeyPem)) {
        if ($DefaultReleasePubKeyPem.Contains("BEGIN PUBLIC KEY")) {
            [System.IO.File]::WriteAllText($OutFile, $DefaultReleasePubKeyPem, [System.Text.UTF8Encoding]::new($false))
            return $true
        }
        if (Test-Path -LiteralPath $DefaultReleasePubKeyPem -PathType Leaf) {
            Copy-Item -LiteralPath $DefaultReleasePubKeyPem -Destination $OutFile -Force
            return $true
        }
        throw "VAEGIS_RELEASE_PUBKEY_PEM is neither a valid PEM public key nor an existing file path."
    }
    return $false
}

function Assert-Ed25519Signature {
    param(
        [Parameter(Mandatory = $true)][string]$SumsFile,
        [Parameter(Mandatory = $true)][string]$SigFile,
        [Parameter(Mandatory = $true)][string]$PubKeyFile
    )
    if (-not (Test-Path -LiteralPath $SigFile -PathType Leaf)) {
        throw "Missing detached Ed25519 signature file: $SigFile"
    }
    $sigLen = (Get-Item -LiteralPath $SigFile).Length
    if ($sigLen -ne 64) {
        throw "Invalid Ed25519 signature size for '$SigFile': expected 64 bytes, got $sigLen."
    }

    $opensslCmd = Get-Command openssl -ErrorAction SilentlyContinue
    if ($null -ne $opensslCmd) {
        $null = & $opensslCmd.Source pkeyutl -verify -rawin -pubin -inkey $PubKeyFile -in $SumsFile -sigfile $SigFile 2>&1
        if ($LASTEXITCODE -eq 0) {
            Write-Log "Ed25519 signature verified OK (openssl pkeyutl -verify -rawin)"
            return
        }
        throw "Ed25519 signature verification FAILED for SHA256SUMS (openssl exit code $LASTEXITCODE)."
    }

    $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
    if ($null -ne $nodeCmd) {
        $jsVerify = 'const fs=require("node:fs"),c=require("node:crypto");const pub=c.createPublicKey(fs.readFileSync(process.argv[1],"utf8"));if(pub.asymmetricKeyType!=="ed25519")process.exit(2);process.exit(c.verify(null,fs.readFileSync(process.argv[2]),pub,fs.readFileSync(process.argv[3]))?0:1);'
        & $nodeCmd.Source -e $jsVerify $PubKeyFile $SumsFile $SigFile
        if ($LASTEXITCODE -eq 0) {
            Write-Log "Ed25519 signature verified OK (node:crypto)"
            return
        }
        throw "Ed25519 signature verification FAILED for SHA256SUMS (node exit code $LASTEXITCODE)."
    }

    throw "Unable to verify Ed25519 SHA256SUMS.sig: install OpenSSL 3+ or Node.js 18+ in PATH."
}

function Get-WindowsTargetTriple {
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ([string]::IsNullOrWhiteSpace($arch)) {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    }
    switch ($arch.ToUpperInvariant()) {
        "AMD64" { return "x86_64-pc-windows-msvc" }
        "X64"   { return "x86_64-pc-windows-msvc" }
        "ARM64" { throw "Windows ARM64 prebuilt binary is not yet published; build from source via cargo install --locked --path crates/vaegis-lite" }
        default { throw "Unsupported Windows architecture: $arch (supported: x64/AMD64)" }
    }
}

function Get-ExpectedHashFromSums {
    param(
        [string]$SumsContent,
        [string]$ArtifactName
    )
    foreach ($line in ($SumsContent -split "`r?`n")) {
        $trimmed = $line.Trim()
        if ([string]::IsNullOrWhiteSpace($trimmed)) { continue }
        if ($trimmed -match '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
            $hash = $Matches[1].ToLowerInvariant()
            $file = [System.IO.Path]::GetFileName($Matches[2].Trim())
            if ($file -eq $ArtifactName) {
                return $hash
            }
        }
    }
    throw "Checksum entry for '$ArtifactName' was not found in SHA256SUMS."
}

function Add-ToUserPathSafely {
    param([Parameter(Mandatory = $true)][string]$Directory)

    $normalizedTarget = $Directory.TrimEnd('\').ToLowerInvariant()
    $currentUserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if (-not [string]::IsNullOrWhiteSpace($currentUserPath)) {
        $entries = $currentUserPath -split ';' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    }

    $alreadyPresent = $false
    foreach ($entry in $entries) {
        if ($entry.Trim().TrimEnd('\').ToLowerInvariant() -eq $normalizedTarget) {
            $alreadyPresent = $true
            break
        }
    }

    if (-not $alreadyPresent) {
        $newEntries = $entries + $Directory
        $updatedUserPath = ($newEntries -join ';')
        [Environment]::SetEnvironmentVariable("Path", $updatedUserPath, "User")
        Write-Log "Added '$Directory' to User PATH."
    } else {
        Write-Log "'$Directory' is already present in User PATH."
    }

    $sessionEntries = ($env:Path -split ';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }
    $inSession = $false
    foreach ($entry in $sessionEntries) {
        if ($entry.Trim().TrimEnd('\').ToLowerInvariant() -eq $normalizedTarget) {
            $inSession = $true
            break
        }
    }
    if (-not $inSession) {
        $env:Path = "$Directory;$env:Path"
    }
}

$Version = $Version.TrimStart('v')
if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$') {
    throw "Invalid -Version semver format: '$Version'"
}
$BaseUrl = $BaseUrl.TrimEnd('/')

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if (-not [string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        $InstallDir = Join-Path $env:LOCALAPPDATA "VAegis\bin"
    } elseif (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) {
        $InstallDir = Join-Path $env:USERPROFILE "AppData\Local\VAegis\bin"
    } else {
        throw "Neither LOCALAPPDATA nor USERPROFILE is set; specify -InstallDir explicitly."
    }
}

$stagingDir = Join-Path ([System.IO.Path]::GetTempPath()) ("vaegis-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $stagingDir -Force | Out-Null

try {
    $payloadPath = ""

    if (-not [string]::IsNullOrWhiteSpace($FromFile)) {
        Write-Log "Running in AIR-GAPPED offline mode (zero network requests)."
        if (-not (Test-Path -LiteralPath $FromFile -PathType Leaf)) {
            throw "Local artifact not found: $FromFile"
        }
        if ([string]::IsNullOrWhiteSpace($Sha256)) {
            throw "Air-gapped -FromFile mode requires -Sha256 <64-char-hex>."
        }
        $resolvedFile = (Resolve-Path -LiteralPath $FromFile).Path
        Assert-FileSha256 -FilePath $resolvedFile -ExpectedSha256 $Sha256
        $payloadPath = $resolvedFile
    } else {
        Assert-HttpsUrl -Url $BaseUrl
        Enable-StrictTls

        $target = Get-WindowsTargetTriple
        $archiveName = "vaegis-v$Version-$target.zip"
        $releaseBase = "$BaseUrl/v$Version"
        $archiveUrl = "$releaseBase/$archiveName"
        $sumsUrl = "$releaseBase/SHA256SUMS"
        $sigUrl = "$releaseBase/SHA256SUMS.sig"

        Assert-HttpsUrl -Url $archiveUrl
        Assert-HttpsUrl -Url $sumsUrl
        Assert-HttpsUrl -Url $sigUrl

        if ([string]::IsNullOrWhiteSpace($Sha256)) {
            $sumsFile = Join-Path $stagingDir "SHA256SUMS"
            $sigFile = Join-Path $stagingDir "SHA256SUMS.sig"
            $pubKeyFile = Join-Path $stagingDir "release_verify.pub.pem"

            # Pre-flight verification gate BEFORE any network requests (zero traffic on fail-fast)
            $hasPubKey = Resolve-ReleasePubKeyFile -OutFile $pubKeyFile
            if (-not $hasPubKey) {
                if ($AllowUnsignedDev) {
                    Write-Warning "[vaegis-install] -AllowUnsignedDev enabled: skipping Ed25519 SHA256SUMS.sig verification (LOCAL DEV ONLY)."
                } else {
                    throw "Refusing unsigned SHA256SUMS in default mode. Provide -PubKeyPem <file> / `$env:VAEGIS_RELEASE_PUBKEY_PEM, pin -Sha256 <hex>, or pass -AllowUnsignedDev for local development testing only."
                }
            }

            Write-Log "Downloading $sumsUrl"
            Invoke-WebRequest -Uri $sumsUrl -OutFile $sumsFile -UseBasicParsing

            if ($hasPubKey) {
                Write-Log "Downloading $sigUrl"
                Invoke-WebRequest -Uri $sigUrl -OutFile $sigFile -UseBasicParsing
                Assert-Ed25519Signature -SumsFile $sumsFile -SigFile $sigFile -PubKeyFile $pubKeyFile
            }

            $sumsContent = [System.IO.File]::ReadAllText($sumsFile, [System.Text.Encoding]::UTF8)
            $Sha256 = Get-ExpectedHashFromSums -SumsContent $sumsContent -ArtifactName $archiveName
        }

        $payloadPath = Join-Path $stagingDir $archiveName
        Write-Log "Downloading $archiveUrl"
        Invoke-WebRequest -Uri $archiveUrl -OutFile $payloadPath -UseBasicParsing

        Assert-FileSha256 -FilePath $payloadPath -ExpectedSha256 $Sha256
    }

    $binarySource = ""
    if ($payloadPath.ToLowerInvariant().EndsWith(".zip")) {
        $extractDir = Join-Path $stagingDir "extracted"
        Expand-Archive -Path $payloadPath -DestinationPath $extractDir -Force
        $found = Get-ChildItem -Path $extractDir -Filter "vaegis.exe" -Recurse -File | Select-Object -First 1
        if ($null -eq $found) {
            throw "Archive '$payloadPath' does not contain 'vaegis.exe'."
        }
        $binarySource = $found.FullName
    } elseif ($payloadPath.ToLowerInvariant().EndsWith(".exe")) {
        $binarySource = $payloadPath
    } else {
        throw "Unsupported artifact type '$payloadPath' (expected .zip or .exe)."
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $destBin = Join-Path $InstallDir "vaegis.exe"
    Copy-Item -LiteralPath $binarySource -Destination $destBin -Force
    Write-Log "Installed vaegis.exe to $destBin"

    Add-ToUserPathSafely -Directory $InstallDir

    Write-Log "Verifying installed binary:"
    & $destBin version
} finally {
    if (Test-Path -LiteralPath $stagingDir) {
        Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
