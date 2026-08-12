# Builds ONLY the 16px toolbar icon as a bold, hand-simplified glyph.
#
# Why: the real Grok-generated raven logo (icon512-master.png / icon128.png /
# icon48.png) is gorgeous and reads perfectly down to 48px, but its fine feather
# linework and low-contrast gradient shading dissolve into an indistinct blob at
# 16px (confirmed by rendering and inspecting it directly). Below ~30px, a
# detailed raster mascot needs a purpose-built bold simplification, not a resize.
#
# This recreates the logo's OWN visual grammar — thick white outline around a
# dark silhouette, plus the bright eye — at a scale that survives 16px
# anti-aliasing, using colors sampled directly from the real logo (not a
# different palette): body #0B0914, outline #FBFBFD, eye #FFFAD2.
#
# Regenerate with: powershell -File extension/icons/build-icon16.ps1

Add-Type -AssemblyName System.Drawing

$Size = 16
$bmp = New-Object System.Drawing.Bitmap $Size, $Size
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.Clear([System.Drawing.Color]::Transparent)

$body    = [System.Drawing.Color]::FromArgb(255, 11, 9, 20)      # #0B0914
$outline = [System.Drawing.Color]::FromArgb(255, 251, 251, 253)  # #FBFBFD
$eye     = [System.Drawing.Color]::FromArgb(255, 255, 250, 210)  # #FFFAD2

function P([double]$x, [double]$y) {
  New-Object System.Drawing.PointF ([float]($x * $Size)), ([float]($y * $Size))
}

# Simplified head+crest silhouette (facing left), same grammar as the real logo:
# rounded head, two big crest zigzags (not six — fine zigzags vanish at 16px),
# and a beak point. Drawn ~10% oversized on the outline pass to create a thick
# rim, then the body fill sits inside it — mimicking the logo's sticker outline.
$silhouette = @(
  (P 0.30 0.18), (P 0.46 0.10), (P 0.62 0.20), (P 0.80 0.14),
  (P 0.66 0.34), (P 0.86 0.36), (P 0.70 0.50), (P 0.62 0.66),
  (P 0.46 0.82), (P 0.34 0.72), (P 0.10 0.62), (P 0.28 0.50),
  (P 0.14 0.40), (P 0.30 0.34)
)

# Outline pass — draw the silhouette thick (wide pen, round joins) so it reads
# as a bold white rim even after 16px anti-aliasing softens it.
$outlinePath = New-Object System.Drawing.Drawing2D.GraphicsPath
$outlinePath.AddClosedCurve($silhouette, 0.3)
$outlinePen = New-Object System.Drawing.Pen($outline, ($Size * 0.22))
$outlinePen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
$g.DrawPath($outlinePen, $outlinePath)
$g.FillPath((New-Object System.Drawing.SolidBrush $outline), $outlinePath)

# Body fill on top, slightly inset, leaving the outline visible as a rim
$bodyBrush = New-Object System.Drawing.SolidBrush $body
$g.FillPath($bodyBrush, $outlinePath)
$insetPen = New-Object System.Drawing.Pen($body, ($Size * 0.10))
$g.DrawPath($insetPen, $outlinePath)

# Bright eye — the highest-contrast single feature on the real logo, and the
# thing most worth preserving when everything else has to simplify away
$eyeBrush = New-Object System.Drawing.SolidBrush $eye
$eyeR = $Size * 0.09
$g.FillEllipse($eyeBrush, ($Size*0.40 - $eyeR), ($Size*0.34 - $eyeR), $eyeR*2, $eyeR*2)

$g.Dispose()
$outPath = Join-Path $PSScriptRoot "icon16.png"
$bmp.Save($outPath, [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()
Write-Output "Wrote $outPath (16x16)"
