# Builds icon512-master.png / icon128.png / icon48.png from the real logo artwork
# at store/logo-source-grok.jpg (Grok-generated raven mascot, provided by Wayne).
#
# Crop coordinates below (x=0, y=203, size=784x784) were derived by auto-detecting
# the bird's bounding box against the gradient background (sampling each row's
# left/right edge as the local background color, then flagging pixels that
# deviate from it) and centering a square crop on the result. If you swap in a
# DIFFERENT source image, these numbers won't apply — redetect the bounding box
# first rather than reusing these blindly.
#
# Does NOT touch icon16.png — that's a hand-simplified glyph (see build-icon16.ps1),
# since fine raster detail doesn't survive down to 16px regardless of crop/resize
# quality (confirmed by direct inspection).
#
# Regenerate with: powershell -File extension/icons/build-icons-from-logo.ps1

Add-Type -AssemblyName System.Drawing

$srcPath  = Join-Path (Split-Path -Parent $PSScriptRoot) "..\store\logo-source-grok.jpg"
$srcPath  = (Resolve-Path $srcPath).Path
$iconsDir = $PSScriptRoot

$cropX = 0
$cropY = 203
$cropSize = 784

$src = [System.Drawing.Bitmap]::FromFile($srcPath)
$cropRect = New-Object System.Drawing.Rectangle $cropX, $cropY, $cropSize, $cropSize
$cropped = New-Object System.Drawing.Bitmap $cropSize, $cropSize
$g = [System.Drawing.Graphics]::FromImage($cropped)
$g.DrawImage($src, (New-Object System.Drawing.Rectangle 0, 0, $cropSize, $cropSize), $cropRect, [System.Drawing.GraphicsUnit]::Pixel)
$g.Dispose()
$src.Dispose()

$cropped.Save((Join-Path $iconsDir "icon512-master.png"), [System.Drawing.Imaging.ImageFormat]::Png)
Write-Output "Wrote icon512-master.png ($cropSize x $cropSize crop)"

function Resize-Icon([int]$size, [string]$outPath) {
  $bmp = New-Object System.Drawing.Bitmap $size, $size
  $gr = [System.Drawing.Graphics]::FromImage($bmp)
  $gr.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
  $gr.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $gr.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $gr.DrawImage($cropped, 0, 0, $size, $size)
  $gr.Dispose()
  $bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
  $bmp.Dispose()
  Write-Output "Wrote $outPath ($size x $size)"
}

Resize-Icon 128 (Join-Path $iconsDir "icon128.png")
Resize-Icon 48  (Join-Path $iconsDir "icon48.png")

$cropped.Dispose()
Write-Output "Done. Run build-icon16.ps1 separately for the 16px glyph (not a resize of this)."
