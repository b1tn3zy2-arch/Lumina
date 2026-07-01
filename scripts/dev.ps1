# Lumina Dev Script (PowerShell)
param(
    [ValidateSet("core", "server", "desktop", "all")]
    [string]$Target = "all",
    [switch]$Watch
)

$ErrorActionPreference = "Stop"

function Invoke-Cargo {
    param([string]$Cmd)
    if ($Watch) {
        cargo watch -x $Cmd
    } else {
        Invoke-Expression "cargo $Cmd"
        if ($LASTEXITCODE -ne 0) { throw "cargo $Cmd failed" }
    }
}

switch ($Target) {
    "core" {
        Write-Host "=== Building lumina-core ===" -ForegroundColor Cyan
        Invoke-Cargo "build -p lumina-core"
        Invoke-Cargo "test -p lumina-core"
    }
    "server" {
        Write-Host "=== Building lumina-server ===" -ForegroundColor Cyan
        Invoke-Cargo "build -p lumina-server"
        Invoke-Cargo "test -p lumina-server"
    }
    "all" {
        Write-Host "=== Building workspace ===" -ForegroundColor Cyan
        Invoke-Cargo "build --workspace"
        Invoke-Cargo "test --workspace"
    }
}

Write-Host "✓ Done" -ForegroundColor Green
