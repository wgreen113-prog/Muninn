# Builds the Chrome Web Store submission zip for Muninn — stages only the files
# manifest.json actually references (excludes dev tooling: build-data.js,
# test-engine.js, build-icons.ps1, the 512px master icon), then zips so
# manifest.json sits at the ZIP ROOT (Chrome Web Store rejects a nested layout).
#
# Regenerate after any extension edit: powershell -File store/build-extension-zip.ps1

$root  = Split-Path -Parent $PSScriptRoot
$src   = Join-Path $root "extension"
$build = Join-Path $env:TEMP "muninn-zip-build"
$zipOut = Join-Path $PSScriptRoot "muninn-extension.zip"

New-Item -ItemType Directory -Path $build -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $build "icons")  -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $build "engine") -Force | Out-Null

Copy-Item (Join-Path $src "manifest.json") $build -Force
Copy-Item (Join-Path $src "background.js") $build -Force
Copy-Item (Join-Path $src "config.js")     $build -Force
Copy-Item (Join-Path $src "content.js")    $build -Force
Copy-Item (Join-Path $src "popup.html")    $build -Force
Copy-Item (Join-Path $src "popup.js")      $build -Force
Copy-Item (Join-Path $src "icons\icon16.png")  (Join-Path $build "icons") -Force
Copy-Item (Join-Path $src "icons\icon48.png")  (Join-Path $build "icons") -Force
Copy-Item (Join-Path $src "icons\icon128.png") (Join-Path $build "icons") -Force
Copy-Item (Join-Path $src "engine\data.js")          (Join-Path $build "engine") -Force
Copy-Item (Join-Path $src "engine\muninn-engine.js") (Join-Path $build "engine") -Force

Compress-Archive -Path "$build\*" -DestinationPath $zipOut -Force

# Verify manifest.json landed at the zip root — the #1 CWS rejection reason if wrong
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::OpenRead($zipOut)
$entries = $zip.Entries | ForEach-Object { $_.FullName }
$zip.Dispose()

Write-Output "Zip contents:"
$entries | Sort-Object | ForEach-Object { Write-Output "  $_" }

if ($entries -contains "manifest.json") {
  Write-Output "`nOK: manifest.json is at the zip root - ready to upload: $zipOut"
} else {
  Write-Output "`nFAIL: manifest.json NOT at root - DO NOT upload this zip"
  exit 1
}
