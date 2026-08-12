# Generates Muninn's toolbar/store icons (16/48/128px) from a hand-drawn vector
# raven silhouette — no source artwork exists, so this IS the source. Uses only
# .NET System.Drawing (no ImageMagick/sharp install needed).
#
# Regenerate with: powershell -File extension/icons/build-icons.ps1

Add-Type -AssemblyName System.Drawing

function New-MuninnIcon {
  param([int]$Size, [string]$OutPath)

  $bmp = New-Object System.Drawing.Bitmap $Size, $Size
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode      = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.PixelOffsetMode    = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
  $g.Clear([System.Drawing.Color]::Transparent)

  # Muninn brand palette
  $void   = [System.Drawing.Color]::FromArgb(255, 8, 10, 15)       # #080A0F
  $raven  = [System.Drawing.Color]::FromArgb(255, 107, 127, 255)   # #6B7FFF
  $pale   = [System.Drawing.Color]::FromArgb(255, 232, 236, 244)   # #E8ECF4

  # Dark circular badge background
  $bgBrush = New-Object System.Drawing.SolidBrush $void
  $g.FillEllipse($bgBrush, 0, 0, $Size, $Size)

  # Accent ring — thin at normal sizes; much thicker at 16px so the brand color
  # still reads once fine detail (beak/tail) can no longer survive at that size.
  $tiny = $Size -le 20
  if ($tiny) {
    $ringWidth = $Size * 0.22
    $ringPen = New-Object System.Drawing.Pen($raven, $ringWidth)
    $inset = $ringWidth / 2
    $g.DrawEllipse($ringPen, $inset, $inset, $Size - 2*$inset, $Size - 2*$inset)
  } else {
    $ringWidth = [Math]::Max(1.0, $Size * 0.045)
    $ringPen = New-Object System.Drawing.Pen($raven, $ringWidth)
    $inset = $Size * 0.05
    $g.DrawEllipse($ringPen, $inset, $inset, $Size - 2*$inset, $Size - 2*$inset)
  }

  # Raven silhouette, built from simple parts (this reads far more reliably than
  # one big spline): a rounded body blob, a crisp beak triangle at the front,
  # and tail-feather triangle(s) at the back.
  function P([double]$x, [double]$y) {
    New-Object System.Drawing.PointF ([float]($x * $Size)), ([float]($y * $Size))
  }

  $birdBrush = New-Object System.Drawing.SolidBrush $pale

  # Body — a smooth, mostly-convex teardrop (head+body merged, no wing notch).
  # At tiny sizes, scaled up slightly to use more of the canvas (fine points don't
  # survive anti-aliasing at 16px, so bigger + blunter reads better than accurate).
  if ($tiny) {
    $bodyPts = @(
      (P 0.40 0.20), (P 0.58 0.19), (P 0.78 0.28), (P 0.88 0.46),
      (P 0.80 0.62), (P 0.62 0.74), (P 0.44 0.74), (P 0.30 0.62),
      (P 0.28 0.44), (P 0.34 0.29)
    )
  } else {
    $bodyPts = @(
      (P 0.44 0.26), (P 0.58 0.25), (P 0.74 0.32), (P 0.82 0.46),
      (P 0.76 0.60), (P 0.62 0.70), (P 0.46 0.70), (P 0.35 0.60),
      (P 0.33 0.45), (P 0.38 0.33)
    )
  }
  $bodyPath = New-Object System.Drawing.Drawing2D.GraphicsPath
  $bodyPath.AddClosedCurve($bodyPts, 0.35)
  $g.FillPath($birdBrush, $bodyPath)

  if ($tiny) {
    # A beak NOTCH cut into the body (subtractive) survives anti-aliasing far
    # better than a thin added sliver, because it's a bounded contrast edge
    # rather than a tapering tip that just gets smoothed away.
    $notchBrush = New-Object System.Drawing.SolidBrush $void
    $notch = @( (P 0.28 0.32), (P 0.08 0.44), (P 0.28 0.58) )
    $g.FillPolygon($notchBrush, $notch)
  } else {
    # Beak — crisp triangle poking left from the throat/face
    $beak = @( (P 0.34 0.42), (P 0.18 0.46), (P 0.35 0.51) )
    $g.FillPolygon($birdBrush, $beak)

    # Tail feathers — two thin triangles fanning back-down from the rear of the body
    $tail1 = @( (P 0.60 0.66), (P 0.86 0.74), (P 0.58 0.72) )
    $tail2 = @( (P 0.50 0.69), (P 0.68 0.90), (P 0.44 0.72) )
    $g.FillPolygon($birdBrush, $tail1)
    $g.FillPolygon($birdBrush, $tail2)
  }

  # Small dark eye punch, upper face — clearly above the beak
  if ($Size -ge 48) {
    $eyeBrush = New-Object System.Drawing.SolidBrush $void
    $eyeR = $Size * 0.032
    $g.FillEllipse($eyeBrush, ($Size*0.46 - $eyeR), ($Size*0.38 - $eyeR), $eyeR*2, $eyeR*2)
  }

  $g.Dispose()
  $bmp.Save($OutPath, [System.Drawing.Imaging.ImageFormat]::Png)
  $bmp.Dispose()
  Write-Output ("Wrote {0} ({1}x{1})" -f $OutPath, $Size)
}

$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
New-MuninnIcon -Size 16  -OutPath (Join-Path $dir "icon16.png")
New-MuninnIcon -Size 48  -OutPath (Join-Path $dir "icon48.png")
New-MuninnIcon -Size 128 -OutPath (Join-Path $dir "icon128.png")
New-MuninnIcon -Size 512 -OutPath (Join-Path $dir "icon512-master.png")
