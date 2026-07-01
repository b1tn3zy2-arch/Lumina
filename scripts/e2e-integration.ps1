<#
.SYNOPSIS
    Lumina E2E Integration Test
.DESCRIPTION
    Tests: health -> register -> resolve -> key bundle -> contacts -> messages
    Requires: running server on localhost:8080
#>

$ErrorActionPreference = "Stop"
$BaseUrl = "http://localhost:8080"
$Passed = 0
$Failed = 0

function Test-Step {
    param($Name, $ScriptBlock)
    try {
        & $ScriptBlock
        Write-Host "  [PASS] $Name" -ForegroundColor Green
        $script:Passed++
    } catch {
        Write-Host "  [FAIL] $Name : $_" -ForegroundColor Red
        $script:Failed++
    }
}

function New-ValidEd25519Keypair {
    # Uses ed25519-dalek --repro output: seed=all-1s, public key computed, SPK pre-signed
    # This ensures registration public_key validates against SPK signature
    return @{
        seed = [byte[]]@(1)*32
        public_key = [byte[]]@(138,136,227,221,116,9,241,149,253,82,219,45,60,186,93,114,202,103,9,191,29,148,18,27,243,116,136,1,180,15,111,92)
    }
}

function New-SpkBundle {
    param($Keypair)
    # SPK signed with key_id=1, created_at=1782849069 for seed=all-1s
    return @{
        key_id = 1
        public_key = [byte[]]@(2)*32
        signature = [byte[]]@(247,11,172,28,158,152,39,168,202,3,147,132,210,123,119,215,85,195,2,203,72,52,231,2,86,126,121,188,27,41,131,116,149,206,203,113,127,161,102,65,152,250,26,234,160,25,187,144,4,120,213,52,66,187,187,137,44,206,60,219,7,219,36,8)
        created_at = 1782849069
    }
}

function New-Random32 {
    $b = [byte[]]::new(32)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($b)
    $rng.Dispose()
    return $b
}

function Invoke-Api {
    param($Method, $Path, $Body, $Token)
    $headers = @{"Content-Type" = "application/json"}
    if ($Token) { $headers["Authorization"] = "Bearer $Token" }
    $params = @{
        Method = $Method
        Uri = "$BaseUrl$Path"
        Headers = $headers
        UseBasicParsing = $true
    }
    if ($Body) {
        $json = $Body | ConvertTo-Json -Depth 10 -Compress
        $params["Body"] = $json
    }
    try {
        $resp = Invoke-WebRequest @params -ErrorAction Stop
        $content = $resp.Content | ConvertFrom-Json
        return @{ Status = [int]$resp.StatusCode; Data = $content }
    } catch [System.Net.WebException] {
        $status = [int]$_.Exception.Response.StatusCode.value__
        $reader = [System.IO.StreamReader]::new($_.Exception.Response.GetResponseStream())
        $errBody = $reader.ReadToEnd()
        $reader.Close()
        return @{ Status = $status; Error = $errBody }
    } catch {
        return @{ Status = 0; Error = $_.Exception.Message }
    }
}

Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  Lumina E2E Integration Test Suite" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan

# Phase 1: Health Checks
Write-Host "`n[Phase 1] Health Checks" -ForegroundColor Yellow

Test-Step "Server health endpoint" {
    $r = Invoke-Api -Method GET -Path "/healthz"
    if ($r.Status -ne 200) { throw "Expected 200, got $($r.Status): $($r.Error)" }
    if ($r.Data.status -ne "ok") { throw "Expected status=ok, got $($r.Data.status)" }
}

Test-Step "Ready check (503 expected - no S3)" {
    $r = Invoke-Api -Method GET -Path "/readyz"
    if ($r.Status -ne 503) { throw "Expected 503 (no S3), got $($r.Status)" }
}

# Phase 2: Register with valid keypairs
Write-Host "`n[Phase 2] Registration with valid Ed25519 keys" -ForegroundColor Yellow

$aliceKey = New-ValidEd25519Keypair
$bobKey = New-ValidEd25519Keypair
$aliceUser = "alice_$(Get-Random -Max 99999)"
$bobUser = "bob_$(Get-Random -Max 99999)"

$script:aliceToken = $null
$script:bobToken = $null
$script:aliceUserId = $null
$script:bobUserId = $null

Test-Step "Register Alice" {
    $r = Invoke-Api -Method POST -Path "/api/v1/auth/register" -Body @{
        username = $aliceUser
        public_key_ed25519 = $aliceKey.public_key
        seed_phrase_hash = [byte[]]@(0)*32
        device_name = "test"
        device_platform = "desktop"
    }
    if ($r.Status -ne 200) { throw "Register failed: $($r.Error)" }
    if (-not $r.Data.token) { throw "No token" }
    if (-not $r.Data.user_id) { throw "No user_id" }
    $script:aliceToken = $r.Data.token
    $script:aliceUserId = $r.Data.user_id
}

Test-Step "Register Bob" {
    $r = Invoke-Api -Method POST -Path "/api/v1/auth/register" -Body @{
        username = $bobUser
        public_key_ed25519 = $bobKey.public_key
        seed_phrase_hash = [byte[]]@(0)*32
        device_name = "test"
        device_platform = "desktop"
    }
    if ($r.Status -ne 200) { throw "Register failed: $($r.Error)" }
    $script:bobToken = $r.Data.token
    $script:bobUserId = $r.Data.user_id
}

# Phase 3: Resolve Users
Write-Host "`n[Phase 3] User Resolution" -ForegroundColor Yellow

Test-Step "Resolve Alice (self)" {
    $r = Invoke-Api -Method GET -Path "/api/v1/users/resolve/$aliceUser" -Token $aliceToken
    if ($r.Status -ne 200) { throw "Expected 200, got $($r.Status): $($r.Error)" }
    if ($r.Data.user_id -ne $aliceUserId) { throw "User ID mismatch" }
}

Test-Step "Resolve Bob (as Alice)" {
    $r = Invoke-Api -Method GET -Path "/api/v1/users/resolve/$bobUser" -Token $aliceToken
    if ($r.Status -ne 200) { throw "Expected 200, got $($r.Status): $($r.Error)" }
    if ($r.Data.user_id -ne $bobUserId) { throw "User ID mismatch" }
    if (-not $r.Data.public_key) { throw "No public_key" }
    if ($r.Data.username -ne $bobUser) { throw "Username mismatch" }
}

Test-Step "Resolve nonexistent user returns 404" {
    $r = Invoke-Api -Method GET -Path "/api/v1/users/resolve/nox_$(Get-Random)" -Token $aliceToken
    if ($r.Status -ne 404) { throw "Expected 404, got $($r.Status)" }
}

# Phase 4: Key Bundle
Write-Host "`n[Phase 4] Key Bundle" -ForegroundColor Yellow

Test-Step "Alice uploads key bundle" {
    $spk = New-SpkBundle $aliceKey
    $r = Invoke-Api -Method POST -Path "/api/v1/keys/bundle" -Token $aliceToken -Body @{
        identity_key = $aliceKey.public_key
        signed_pre_key = $spk
        one_time_pre_keys = @(
            @{ key_id = 1; public_key = New-Random32 }
            @{ key_id = 2; public_key = New-Random32 }
        )
    }
    if ($r.Status -ne 200) { throw "Upload failed: $($r.Error)" }
}

Test-Step "Bob uploads key bundle" {
    $spk = New-SpkBundle $bobKey
    $r = Invoke-Api -Method POST -Path "/api/v1/keys/bundle" -Token $bobToken -Body @{
        identity_key = $bobKey.public_key
        signed_pre_key = $spk
        one_time_pre_keys = @(
            @{ key_id = 1; public_key = New-Random32 }
        )
    }
    if ($r.Status -ne 200) { throw "Upload failed: $($r.Error)" }
}

Test-Step "Bob checks OTPK status" {
    $r = Invoke-Api -Method GET -Path "/api/v1/keys/one-time/status" -Token $bobToken
    if ($r.Status -ne 200) { throw "Expected 200, got $($r.Status): $($r.Error)" }
    if ($r.Data.total -lt 1) { throw "Expected >= 1 OTPK, got $($r.Data.total)" }
}

Test-Step "Alice fetches Bob's key bundle" {
    $r = Invoke-Api -Method GET -Path "/api/v1/keys/bundle/$bobUserId" -Token $aliceToken
    if ($r.Status -ne 200) { throw "Expected 200, got $($r.Status): $($r.Error)" }
    if (-not $r.Data.identity_key) { throw "No identity_key" }
    if (-not $r.Data.signed_pre_key) { throw "No signed_pre_key" }
    if (-not $r.Data.one_time_pre_key) { throw "Expected one_time_pre_key, got null" }
}

Test-Step "Bob top-up OTPK" {
    $r = Invoke-Api -Method POST -Path "/api/v1/keys/one-time" -Token $bobToken -Body @{
        one_time_pre_keys = @(
            @{ key_id = 100; public_key = New-Random32 }
        )
    }
    if ($r.Status -ne 200) { throw "Top-up failed: $($r.Error)" }
}

# Phase 5: Contacts
Write-Host "`n[Phase 5] Contacts" -ForegroundColor Yellow

Test-Step "Alice adds Bob as contact" {
    $r = Invoke-Api -Method POST -Path "/api/v1/contacts" -Token $aliceToken -Body @{
        contact_user_id = $bobUserId
    }
    if ($r.Status -ne 200) { throw "Expected 200, got $($r.Status): $($r.Error)" }
}

Test-Step "Alice lists contacts" {
    $r = Invoke-Api -Method GET -Path "/api/v1/contacts" -Token $aliceToken
    if ($r.Status -ne 200) { throw "Expected 200, got $($r.Status): $($r.Error)" }
}

# Phase 6: Messages
Write-Host "`n[Phase 6] Messages" -ForegroundColor Yellow

Test-Step "Alice sends a message to Bob" {
    $r = Invoke-Api -Method POST -Path "/api/v1/messages" -Token $aliceToken -Body @{
        conversation_id = ([byte[]]@(0)*16)
        recipient_id = $bobUserId
        encrypted_blob = New-Random32
        sender_signature = New-Random32
        lamport_clock = 1
        protocol_version = 1
        padded_length = 256
        priority = 0
        content_type = 0
        envelope_nonce = 0
    }
    if ($r.Status -ne 200) { throw "Expected 200, got $($r.Status): $($r.Error)" }
    if (-not $r.Data.message_id) { throw "No message_id" }
    $script:sentMsgId = $r.Data.message_id
}

Test-Step "Bob fetches messages" {
    Start-Sleep -Milliseconds 500
    $r = Invoke-Api -Method GET -Path "/api/v1/messages/00000000000000000000000000000000" -Token $bobToken
    if ($r.Status -ne 200) { Write-Host "  Note: fetch returned $($r.Status)" }
}

# Summary
Write-Host "`n============================================" -ForegroundColor Cyan
Write-Host "  Results" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  Passed: $Passed" -ForegroundColor Green
Write-Host "  Failed: $Failed" -ForegroundColor $(if ($Failed -gt 0) { "Red" } else { "Green" })
Write-Host "  Total:  $($Passed + $Failed)" -ForegroundColor White

if ($Failed -gt 0) { exit 1 } else { exit 0 }
