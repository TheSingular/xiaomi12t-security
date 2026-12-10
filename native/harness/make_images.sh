#!/usr/bin/env bash
# Generates the test images for the native fixes into <out>/png and <out>/heif.
#
# Usage: native/harness/make_images.sh <out folder>
# Needs ImageMagick 7 (magick), heif-enc (libheif, x265) and avifenc (libavif).
#
# png/: one image per PNG colour type and bit depth this tool can write, with and
#   without transparency (tRNS), interlaced, tiny and large. The fixed libpng is
#   also checked against the test images that come with its source
#   (contrib/testpngs), which cover every colour type and bit depth.
# heif/: HEIF (HEVC) and AVIF still images, of an even, an odd and a grid size,
#   for tests of the media server's image decoders.
set -euo pipefail
[ $# -eq 1 ] || { echo "usage: $0 <out folder>" >&2; exit 2; }
out=$1
mkdir -p "$out/png" "$out/heif" "$out/src"
p=$out/png
s=$out/src

magick rose: -resize '333x217!' "$s/rose.png"
magick logo: -resize 640x480 "$s/logo.png"
magick wizard: -resize 320x400 "$s/wizard.png"
magick -seed 7 -size 3000x2000 plasma:fractal "$s/plasma.png"

magick "$s/rose.png" PNG24:"$p/rgb8.png"
magick "$s/rose.png" -depth 16 PNG48:"$p/rgb16.png"
magick "$s/logo.png" -transparent white PNG32:"$p/rgba8.png"
magick "$s/logo.png" -transparent white -depth 16 PNG64:"$p/rgba16.png"
magick "$s/logo.png" -transparent white PNG8:"$p/palette8-trns.png"
magick "$s/rose.png" -colors 16 -define png:bit-depth=4 -define png:color-type=3 "$p/palette4.png"
magick "$s/logo.png" -resize 200x150 -monochrome -transparent white -define png:bit-depth=1 \
    -define png:color-type=3 "$p/palette1-trns.png"
magick "$s/wizard.png" -colorspace Gray -define png:color-type=0 -define png:bit-depth=8 "$p/gray8.png"
magick "$s/wizard.png" -colorspace Gray -transparent white -define png:color-type=0 \
    -define png:bit-depth=8 "$p/gray8-trns.png"
magick "$s/wizard.png" -colorspace Gray -depth 16 -define png:color-type=0 -define png:bit-depth=16 \
    "$p/gray16.png"
magick "$s/wizard.png" -colorspace Gray -alpha set -channel A -evaluate set 60% +channel \
    -define png:color-type=4 -define png:bit-depth=8 "$p/gray-alpha8.png"
magick "$s/rose.png" -transparent "rgb(255,255,255)" -define png:color-type=2 \
    -define png:bit-depth=8 "$p/rgb8-trns.png"
magick "$s/logo.png" -transparent white -interlace PNG PNG8:"$p/palette8-trns-interlaced.png"
magick "$s/logo.png" -transparent white -interlace PNG PNG32:"$p/rgba8-interlaced.png"
magick "$s/rose.png" -set gamma 0.6 -define png:include-chunk=gAMA,cHRM PNG24:"$p/rgb8-gama-chrm.png"
magick -size 1x1 xc:red PNG24:"$p/tiny.png"
magick "$s/plasma.png" PNG24:"$p/large-rgb8.png"

# 8-bit sources give 8-bit HEIC; heif-enc makes 10-bit HEIC from 16-bit PNGs.
# One 10-bit grid is kept on purpose: the stock decoders of OS2.0.219.0 return no
# image for it, and a fix must not change that either.
magick "$s/rose.png" -resize '512x512!' -depth 8 "$s/even.png"
magick -seed 3 -size 333x217 plasma: -depth 8 "$s/odd.png"
magick -seed 5 -size 2048x1536 plasma: -depth 8 "$s/grid.png"
magick -seed 5 -size 2048x1536 plasma: -depth 16 "$s/grid16.png"
for name in even odd; do
    heif-enc -q 70 "$s/$name.png" -o "$out/heif/$name.heic" > /dev/null
    avifenc -s 8 "$s/$name.png" "$out/heif/$name.avif" > /dev/null
done
heif-enc -q 70 --cut-tiles 512 "$s/grid.png" -o "$out/heif/grid.heic" > /dev/null
heif-enc -q 70 --cut-tiles 512 "$s/grid16.png" -o "$out/heif/grid-10bit.heic" > /dev/null
avifenc -s 8 --grid 2x2 "$s/grid.png" "$out/heif/grid.avif" > /dev/null
rm -rf "$s"
ls -l "$out/png" "$out/heif"
