$ErrorActionPreference = "Stop"

# Build standalone Windows executables (GUI windowed + CLI console) using Python 3.13 + PyInstaller
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

$PyArgs = @("-3.13")
& py @PyArgs -c "import cryptography, PyInstaller" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "Python 3.13 with 'cryptography' and 'pyinstaller' is required. Install via: py -3.13 -m pip install cryptography pyinstaller"
}

$CommonArgs = @(
    "--onefile",
    "--clean",
    "--noconfirm",
    "--add-data", "ctf_ovpn/gui_static;ctf_ovpn/gui_static",
    "--exclude-module", "tkinter",
    "--exclude-module", "unittest",
    "--exclude-module", "pytest"
)

Write-Host "[1/2] Building ctf-ovpn.exe (CLI console)..."
& py @PyArgs -m PyInstaller @CommonArgs --console --name "ctf-ovpn" ctf_ovpn.py
if ($LASTEXITCODE -ne 0) { throw "CLI build failed with exit code $LASTEXITCODE" }

Write-Host "[2/2] Building VPNGateway.exe (Windowed GUI)..."
& py @PyArgs -m PyInstaller @CommonArgs --windowed --name "VPNGateway" ctf_ovpn_gui.py
if ($LASTEXITCODE -ne 0) { throw "GUI build failed with exit code $LASTEXITCODE" }

foreach ($name in @("ctf-ovpn.exe", "VPNGateway.exe")) {
    $item = Get-Item (Join-Path $ProjectRoot "dist\$name")
    Write-Host ("[OK] Built {0} ({1:N2} MB)" -f $item.FullName, ($item.Length / 1MB))
}
