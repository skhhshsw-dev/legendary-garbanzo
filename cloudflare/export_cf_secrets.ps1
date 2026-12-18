param(
    [switch]$Deploy,
    [switch]$PublishRelease,
    [switch]$SkipBulkSlots,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$CfDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$BuildDir = Join-Path (Split-Path -Parent $CfDir) "build"

function ConvertTo-Base64Url([byte[]]$Bytes) {
    [Convert]::ToBase64String($Bytes).TrimEnd('=') -replace '\+', '-' -replace '/', '_'
}

function Put-WranglerSecret([string]$Name, [string]$Value) {
    if ($DryRun) {
        Write-Host "[DryRun] would set secret $Name (len=$($Value.Length))"
        return
    }
    $Value | npx.cmd wrangler secret put $Name | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "wrangler secret put $Name failed" }
}

Push-Location $CfDir
try {
    # 1. admin_secret.dat -> SLTN_ADMIN_SECRET_HEX
    $adminPath = Join-Path $BuildDir "admin_secret.dat"
    $adminBytes = [System.IO.File]::ReadAllBytes($adminPath)
    if ($adminBytes.Length -ne 56) { throw "Invalid admin_secret.dat size ($($adminBytes.Length))" }
    $adminHex = ([BitConverter]::ToString($adminBytes) -replace '-', '').ToLowerInvariant()

    # 2. update_sign.dat -> SLTN_ECDSA_JWK
    $signPath = Join-Path $BuildDir "update_sign.dat"
    $signBytes = [System.IO.File]::ReadAllBytes($signPath)
    if ($signBytes.Length -ne 400) { throw "Invalid update_sign.dat size ($($signBytes.Length))" }
    $privLen = [BitConverter]::ToUInt32($signBytes, 8)
    $eccMagic = [BitConverter]::ToUInt32($signBytes, 16)
    $cbKey = [BitConverter]::ToUInt32($signBytes, 20)
    if ($eccMagic -ne 0x32534345 -or $cbKey -ne 32 -or $privLen -lt 104) {
        throw "Unexpected BCRYPT_ECCKEY_BLOB header inside update_sign.dat"
    }
    $xBytes = $signBytes[24..55]
    $yBytes = $signBytes[56..87]
    $dBytes = $signBytes[88..119]
    $jwkObj = @{
        kty = "EC"
        crv = "P-256"
        x   = (ConvertTo-Base64Url $xBytes)
        y   = (ConvertTo-Base64Url $yBytes)
        d   = (ConvertTo-Base64Url $dBytes)
        ext = $true
    }
    $jwkJson = $jwkObj | ConvertTo-Json -Compress

    # 3. discord_config.dat -> DISCORD_WEBHOOK & DISCORD_BOT_TOKEN
    $dcPath = Join-Path $BuildDir "discord_config.dat"
    $webhook = ""
    $botToken = ""
    if (Test-Path $dcPath) {
        foreach ($line in Get-Content $dcPath) {
            if ($line -match '^webhook=(.+)$') { $webhook = $Matches[1].Trim() }
            elseif ($line -match '^bot_token=(.+)$') { $botToken = $Matches[1].Trim() }
        }
    }

    # 4. server_pass.txt -> ADMIN_PASSWORD + random SESSION_SECRET
    $passPath = Join-Path $BuildDir "server_pass.txt"
    $adminPass = ""
    if (Test-Path $passPath) {
        $adminPass = (Get-Content $passPath -Raw).Trim()
    }
    if (-not $adminPass) {
        $rngPass = New-Object byte[] 12
        [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rngPass)
        $adminPass = ConvertTo-Base64Url $rngPass
        Write-Host "[setup] Generated ADMIN_PASSWORD for dashboard (save it cleanly from server_pass.txt if needed)"
    }
    $rngSess = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($rngSess)
    $sessSecret = ([BitConverter]::ToString($rngSess) -replace '-', '').ToLowerInvariant()

    Write-Host "[ok] Parsed admin_secret.dat, update_sign.dat -> ECDSA JWK, discord_config.dat"

    if (-not $DryRun) {
        # Ensure SLTN_KV namespace exists in wrangler.toml
        $tomlPath = Join-Path $CfDir "wrangler.toml"
        $tomlText = Get-Content $tomlPath -Raw
        if ($tomlText -match 'REPLACE_WITH_KV_NAMESPACE_ID') {
            Write-Host "[kv] Creating SLTN_KV namespace on Cloudflare..."
            $kvOut = npx.cmd wrangler kv namespace create SLTN_KV 2>&1 | Out-String
            Write-Host $kvOut
            if ($kvOut -match 'id\s*=\s*"([0-9a-fA-F]+)"') {
                $kvId = $Matches[1]
                $tomlText = $tomlText -replace 'REPLACE_WITH_KV_NAMESPACE_ID', $kvId
                Set-Content -Path $tomlPath -Value $tomlText -NoNewline
                Write-Host "[kv] Updated wrangler.toml with SLTN_KV id=$kvId"
            } else {
                throw "Could not parse KV namespace id from wrangler output."
            }
        }
    }

    Put-WranglerSecret "SLTN_ADMIN_SECRET_HEX" $adminHex
    Put-WranglerSecret "SLTN_ECDSA_JWK" $jwkJson
    Put-WranglerSecret "ADMIN_PASSWORD" $adminPass
    Put-WranglerSecret "SESSION_SECRET" $sessSecret
    if ($webhook) { Put-WranglerSecret "DISCORD_WEBHOOK" $webhook }
    if ($botToken) { Put-WranglerSecret "DISCORD_BOT_TOKEN" $botToken }

    # 5. Export existing slots from build\solute.pak into KV bulk JSON
    $pakPath = Join-Path $BuildDir "solute.pak"
    if (-not $SkipBulkSlots -and (Test-Path $pakPath)) {
        $pakBytes = [System.IO.File]::ReadAllBytes($pakPath)
        $pakMagic = [BitConverter]::ToUInt32($pakBytes, 0)
        $slotCount = [BitConverter]::ToUInt32($pakBytes, 8)
        if ($pakMagic -eq 0x4E544C53 -and $slotCount -gt 0 -and $pakBytes.Length -ge (88 + $slotCount * 216)) {
            $items = @()
            for ($i = 0; $i -lt $slotCount; $i++) {
                $off = 88 + $i * 216
                $slotSlice = $pakBytes[$off..($off + 215)]
                $macHex = ([BitConverter]::ToString($slotSlice[0..31]) -replace '-', '').ToUpperInvariant()
                $slotHex = ([BitConverter]::ToString($slotSlice) -replace '-', '').ToUpperInvariant()
                $items += @{
                    key   = "slot:$macHex"
                    value = (@{ slot = $slotHex; imported = $true } | ConvertTo-Json -Compress)
                }
            }
            $tmpJson = Join-Path $env:TEMP "sltn_kv_slots_$PID.json"
            [System.IO.File]::WriteAllText($tmpJson, ($items | ConvertTo-Json -Compress -Depth 4))
            try {
                Write-Host "[kv] Exported $slotCount existing vault slots from solute.pak"
                if (-not $DryRun) {
                    npx.cmd wrangler kv bulk put $tmpJson --binding SLTN_KV --remote | Out-Host
                    if ($LASTEXITCODE -ne 0) { throw "wrangler kv bulk put failed" }
                }
            } finally {
                Remove-Item $tmpJson -ErrorAction SilentlyContinue
            }
        }
    }

    if ($Deploy -and -not $DryRun) {
        Write-Host "[deploy] Deploying Cloudflare Worker..."
        npx.cmd wrangler deploy | Out-Host
        if ($LASTEXITCODE -ne 0) { throw "wrangler deploy failed" }
    }

    if ($Deploy -or $PublishRelease) {
        $ghUpd = Join-Path $BuildDir "gh_updates\api"
        $verFile = Join-Path $ghUpd "version"
        $exeFile = Join-Path $ghUpd "download\InternalHost.exe"
        if ((Test-Path $verFile) -and (Test-Path $exeFile)) {
            if ($DryRun) {
                Write-Host "[DryRun] would upload rel:version and rel:file:InternalHost.exe to SLTN_KV"
            } else {
                Write-Host "[kv] Uploading signed InternalHost.exe + manifest directly to SLTN_KV (no public GitHub needed)..."
                npx.cmd wrangler kv key put "rel:version" --path $verFile --binding SLTN_KV --remote | Out-Host
                if ($LASTEXITCODE -ne 0) { throw "wrangler kv key put rel:version failed" }
                npx.cmd wrangler kv key put "rel:file:InternalHost.exe" --path $exeFile --binding SLTN_KV --remote | Out-Host
                if ($LASTEXITCODE -ne 0) { throw "wrangler kv key put rel:file:InternalHost.exe failed" }
                Write-Host "[kv] Signed release live directly on Worker /api/version & /api/download/InternalHost.exe"
            }
        }
    }
    Write-Host "[done] Secrets, KV & private release ready."
} finally {
    Pop-Location
}
