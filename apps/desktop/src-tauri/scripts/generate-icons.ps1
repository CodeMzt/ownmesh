# Generates Tauri icon assets for apps/desktop/src-tauri/icons from the brand source PNG.
# Source of truth: design/brand/shots/app-icon-light-1024.png (OwnMesh brand asset).
# Windows PowerShell 5.1+ / PowerShell 7 with System.Drawing (Windows).
#
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File scripts\generate-icons.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$srcTauri = Split-Path -Parent $here
$repoRoot = Resolve-Path (Join-Path $srcTauri '..\..\..')
$sourcePng = Join-Path $repoRoot 'design\brand\shots\app-icon-light-1024.png'
$outDir = Join-Path $srcTauri 'icons'
if (-not (Test-Path -LiteralPath $sourcePng)) { throw "brand source icon not found: $sourcePng" }
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

function Resize-Png([System.Drawing.Image]$source, [int]$size, [string]$dest) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.CompositingMode = [System.Drawing.Drawing2D.CompositingMode]::SourceCopy
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.DrawImage($source, 0, 0, $size, $size)
    $g.Dispose()
    $bmp.Save($dest, [System.Drawing.Imaging.ImageFormat]::Png)
    return $bmp
}

function Get-IcoEntryBytes([System.Drawing.Bitmap]$bmp) {
    $w = $bmp.Width; $h = $bmp.Height
    $rect = New-Object System.Drawing.Rectangle 0, 0, $w, $h
    $data = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $stride = $data.Stride
    $raw = New-Object byte[] ($stride * $h)
    [System.Runtime.InteropServices.Marshal]::Copy($data.Scan0, $raw, 0, $raw.Length)
    $bmp.UnlockBits($data)

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter $ms
    # BITMAPINFOHEADER (height doubled: XOR + AND masks)
    $bw.Write([uint32]40)
    $bw.Write([int32]$w)
    $bw.Write([int32]($h * 2))
    $bw.Write([uint16]1)
    $bw.Write([uint16]32)
    $bw.Write([uint32]0)
    $bw.Write([uint32]($w * $h * 4))
    $bw.Write([int32]0); $bw.Write([int32]0); $bw.Write([uint32]0); $bw.Write([uint32]0)
    # XOR bitmap: bottom-up BGRA rows
    for ($y = $h - 1; $y -ge 0; $y--) {
        $bw.Write($raw, $y * $stride, $w * 4)
    }
    # AND mask: all zero (alpha channel carries transparency), rows padded to 32 bits
    $maskRow = [int]([math]::Ceiling($w / 32.0) * 4)
    $mask = New-Object byte[] ($maskRow * $h)
    $bw.Write($mask)
    $bw.Flush()
    return $ms.ToArray()
}

$src = [System.Drawing.Image]::FromFile($sourcePng)
try {
    # PNG icons listed in tauri.conf.json bundle.icon
    $pngs = @(
        @{ size = 32;  name = '32x32.png' },
        @{ size = 128; name = '128x128.png' },
        @{ size = 256; name = '128x128@2x.png' },
        @{ size = 512; name = 'icon.png' }
    )
    foreach ($p in $pngs) {
        $b = Resize-Png $src $p.size (Join-Path $outDir $p.name)
        $b.Dispose()
    }

    # Windows .ico with uncompressed 32-bpp DIB entries (16..256 px)
    $icoSizes = @(16, 24, 32, 48, 64, 128, 256)
    $entries = @()
    foreach ($s in $icoSizes) {
        $b = Resize-Png $src $s (Join-Path $env:TEMP ("ownmesh-ico-$s.png"))
        $bytes = Get-IcoEntryBytes $b
        $entries += ,@($s, $bytes)
        $b.Dispose()
        Remove-Item -LiteralPath (Join-Path $env:TEMP ("ownmesh-ico-$s.png")) -ErrorAction SilentlyContinue
    }
    $icoPath = Join-Path $outDir 'icon.ico'
    $fs = [System.IO.File]::Create($icoPath)
    $bw = New-Object System.IO.BinaryWriter $fs
    $bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$entries.Count)
    $offset = 6 + 16 * $entries.Count
    foreach ($e in $entries) {
        $s = [int]$e[0]; $bytes = [byte[]]$e[1]
        $dim = if ($s -ge 256) { 0 } else { $s }
        $bw.Write([byte]$dim); $bw.Write([byte]$dim); $bw.Write([byte]0); $bw.Write([byte]0)
        $bw.Write([uint16]1); $bw.Write([uint16]32)
        $bw.Write([uint32]$bytes.Length); $bw.Write([uint32]$offset)
        $offset += $bytes.Length
    }
    foreach ($e in $entries) { $bw.Write([byte[]]$e[1]) }
    $bw.Flush(); $fs.Dispose()
    Write-Host "Generated icons in $outDir (from $sourcePng)"
} finally {
    $src.Dispose()
}
