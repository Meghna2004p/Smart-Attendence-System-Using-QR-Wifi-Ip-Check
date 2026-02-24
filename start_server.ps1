# Smart Attendance System - Auto Server Starter
# PowerShell Script with Advanced Features

param(
    [int]$Port = 8000,
    [switch]$Open,
    [switch]$Firewall,
    [switch]$WriteEnv,
    [switch]$Prod
)

# Helper: Update or insert KEY=VALUE in a .env file
function Set-EnvValue {
    param(
        [string]$Path,
        [string]$Key,
        [string]$Value
    )
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType File -Path $Path -Force | Out-Null }
    $content = Get-Content -LiteralPath $Path -Raw -ErrorAction SilentlyContinue
    if ($null -eq $content) { $content = "" }
    $pattern = "(?m)^(" + [regex]::Escape($Key) + ")\s*=.*$"
    if ($content -match $pattern) {
        $updated = [regex]::Replace($content, $pattern, "$1=$Value")
    }
    else {
        if ($content -and -not $content.EndsWith("`n")) { $content += "`n" }
        $updated = $content + "$Key=$Value`n"
    }
    Set-Content -LiteralPath $Path -Value $updated -NoNewline -Encoding UTF8
}

# Helper: Add Windows Firewall rule for the specified port (Private profile)
function Ensure-FirewallRule {
    param([int]$Port)
    try {
        $null = net session 2>$null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[INFO] Skipping firewall rule (not running as Administrator)." -ForegroundColor Yellow
            return
        }
        $ruleName = "Smart Attendance Dev $Port"
        $exists = netsh advfirewall firewall show rule name="$ruleName" | Select-String -Quiet 'Rule Name'
        if (-not $exists) {
            Write-Host "[INFO] Adding Windows Firewall rule for port $Port (Private profile)..." -ForegroundColor Cyan
            $null = netsh advfirewall firewall add rule name="$ruleName" dir=in action=allow protocol=TCP localport=$Port profile=Private
        } else {
            Write-Host "[INFO] Firewall rule already exists for port $Port." -ForegroundColor DarkGray
        }
    } catch {
        Write-Host "[WARN] Failed to add firewall rule automatically." -ForegroundColor Yellow
    }
}

# Helper: Choose Python executable (prefer .venv)
function Get-PythonPath {
    if (Test-Path ".venv\Scripts\python.exe") { return ".venv\Scripts\python.exe" }
    return "python"
}

# Set console colors and title
$Host.UI.RawUI.WindowTitle = "Smart Attendance Server"
$Host.UI.RawUI.BackgroundColor = "Black"
$Host.UI.RawUI.ForegroundColor = "Green"

# Clear screen
Clear-Host

# Function to display banner
function Show-Banner {
    Write-Host "=============================================" -ForegroundColor Cyan
    Write-Host "    SMART ATTENDANCE SYSTEM SERVER" -ForegroundColor Yellow
    Write-Host "=============================================" -ForegroundColor Cyan
    Write-Host ""
}

# Function to get WiFi IP address
function Get-WiFiIP {
    try {
        $wifiAdapter = Get-NetAdapter -Name "*WiFi*" | Where-Object {$_.Status -eq "Up"}
        if ($wifiAdapter) {
            $ip = Get-NetIPAddress -InterfaceIndex $wifiAdapter.InterfaceIndex -AddressFamily IPv4 | Where-Object {$_.IPAddress -notlike "169.254.*"}
            return $ip.IPAddress
        }
    }
    catch {
        # Fallback method
        $ipconfig = ipconfig | Where-Object {$_ -match "IPv4 Address"}
        if ($ipconfig) {
            $ip = ($ipconfig[0] -split ":")[1].Trim()
            return $ip
        }
    }
    return "Unable to detect"
}

# Function to generate simple QR code text
function Show-QRInfo {
    param($url)
    Write-Host "📱 QR CODE INFO:" -ForegroundColor Magenta
    Write-Host "   You can create a QR code with this URL:" -ForegroundColor White
    Write-Host "   $url" -ForegroundColor Yellow
    Write-Host "   Use any QR code generator website to create a QR for easy mobile access!" -ForegroundColor Gray
    Write-Host ""
}

# Function to test if port is available
function Test-Port {
    param($port)
    try {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Any, $port)
        $listener.Start()
        $listener.Stop()
        return $true
    }
    catch {
        return $false
    }
}

# Main script
Show-Banner

Write-Host "🔍 Detecting network configuration..." -ForegroundColor Yellow
Start-Sleep -Seconds 1

$localIP = Get-WiFiIP
# Use parameterized port
$port = $Port

Write-Host "✅ Network Detection Complete!" -ForegroundColor Green
Write-Host ""

Write-Host "🌐 NETWORK INFORMATION:" -ForegroundColor Cyan
Write-Host "   Your Computer IP: $localIP" -ForegroundColor White
Write-Host "   Server Port: $port" -ForegroundColor White
Write-Host ""

Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "    ACCESS URLS FOR YOUR DEVICES" -ForegroundColor Yellow
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "💻 From THIS computer:" -ForegroundColor Magenta
Write-Host "   http://localhost:$port" -ForegroundColor Green
Write-Host "   http://127.0.0.1:$port" -ForegroundColor Green
Write-Host ""

Write-Host "📱 From OTHER devices (phone/tablet/laptop):" -ForegroundColor Magenta
Write-Host "   http://${localIP}:$port" -ForegroundColor Yellow
Write-Host ""

# Show QR info
Show-QRInfo "http://${localIP}:$port"

# Optionally write/update .env based on flags
if ($WriteEnv -or $Prod) {
    $envPath = Join-Path -Path $PSScriptRoot -ChildPath ".env"
    $allowed = "127.0.0.1,localhost,$localIP"
    $debugVal = if ($Prod) { "False" } else { "True" }

    # Ensure SECRET_KEY exists
    $secret = $null
    if (Test-Path -LiteralPath $envPath) {
        $raw = Get-Content -LiteralPath $envPath -Raw -ErrorAction SilentlyContinue
        if ($raw) {
            $m = [regex]::Match($raw, "(?m)^SECRET_KEY\s*=\s*(.+)$")
            if ($m.Success) { $secret = $m.Groups[1].Value.Trim() }
        }
    }
    if (-not $secret) {
        # Generate a random base64-ish secret
        $bytes = New-Object byte[] 48
        [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        $secret = [Convert]::ToBase64String($bytes)
    }

    Set-EnvValue -Path $envPath -Key "ALLOWED_HOSTS" -Value $allowed
    Set-EnvValue -Path $envPath -Key "DEBUG" -Value $debugVal
    Set-EnvValue -Path $envPath -Key "SECRET_KEY" -Value $secret

    Write-Host "[INFO] .env updated at $envPath" -ForegroundColor Cyan
}

Write-Host "=============================================" -ForegroundColor Cyan
Write-Host ""

Write-Host "⚠️  IMPORTANT NOTES:" -ForegroundColor Red
Write-Host "   • Make sure other devices are on the SAME WiFi network" -ForegroundColor White
Write-Host "   • If it doesn't work, check Windows Firewall settings" -ForegroundColor White
Write-Host "   • Press Ctrl+C to stop the server" -ForegroundColor White
Write-Host ""

# Check if port is available
if (-not (Test-Port $port)) {
    Write-Host "⚠️  WARNING: Port $port might be in use!" -ForegroundColor Red
    Write-Host "   If server fails to start, try closing other applications" -ForegroundColor Yellow
    Write-Host ""
}

# Optionally open browser now
if ($Open) {
    Start-Process "http://localhost:$port" | Out-Null
}

# Optionally add firewall rule (requires Admin)
if ($Firewall) {
    Ensure-FirewallRule -Port $port
}

Write-Host "🚀 Starting Django server..." -ForegroundColor Green
Write-Host "   Please wait, this may take a few seconds..." -ForegroundColor Gray
Write-Host ""

# Start the server
try {
    $py = Get-PythonPath
    & $py manage.py runserver 0.0.0.0:$port
}
catch {
    Write-Host "❌ Error starting server!" -ForegroundColor Red
    Write-Host "   Make sure you're in the correct directory and Python/Django is installed" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Press any key to exit..." -ForegroundColor Gray
$null = $Host.UI.RawUI.ReadKey("NoEcho,IncludeKeyDown")
