# Hyperpass brand kit v1.1

Source specification sheet: `hyperpass-brandkit-v1.1.jpg` (December 2026).
Regenerate PNGs with `brand/generate.py`. All assets live in this repo and
deploy with the site; never carry brand binaries deploy-only.

## Mark

Keyhole figure with visor eyes. Black mark on light surfaces, white mark on
dark surfaces. Never recolor, outline, or place the white mark on white or
the black mark on black. Auth surfaces use the light lockup treatment
(Google-like, white default, system dark); marketing uses dark.

## Palette

| Token | Hex | Use |
|---|---|---|
| Vault Obsidian | `#0E1013` | Primary dark background, black mark |
| Charcoal Surface | `#181B20` | Cards and UI containers on dark |
| Pure White | `#FFFFFF` | Brand mark and primary text on dark, light background |
| Muted Slate | `#8E95A2` | Subtitles and metadata |
| Emerald Verified | `#10B981` | Authentication accent, sparingly |

## Typography

- Headline and UI: geometric sans, Inter or Geist, system-ui fallback.
- Monospace: JetBrains Mono for FIDs, hashes, and code.
- Wordmark: "Hyperpass", bold, tight tracking, sentence case.

## Files

| File | Size | Use |
|---|---|---|
| `mark-black.svg/png` | 720x1000 png | Mark on light, transparent |
| `mark-white.svg/png` | 720x1000 png | Mark on dark, transparent |
| `app-icon-dark.svg`, `app-icon-dark-512.png` | 512 | Dark app icon |
| `app-icon-light.svg`, `app-icon-light-512.png` | 512 | Light app icon |
| `avatar-dark.svg`, `avatar-dark-512.png` | 512 | Circle profile avatar |
| `avatar-light.svg`, `avatar-light-512.png` | 512 | Circle avatar, light |
| `favicon-16.png`, `favicon-32.png`, `favicon.ico` | 16/32 | Favicons |
| `lockup-dark.svg/png` | 1600x480 | Horizontal lockup on Obsidian |
| `lockup-light.svg/png` | 1600x480 | Horizontal lockup on white |
| `og.png` | 1200x630 | Social/Open Graph card, copy below |
| `hyperpass-brandkit-v1.1.jpg` | 864x1152 | Original specification sheet |

Root copies served by the site: `og.png`, `favicon.svg`, `favicon.png`,
`favicon.ico`, `apple-touch-icon.png`, `icon-192.png`, `icon-512.png`,
`avatar.png`, `logo.svg` (black mark), `logo-inverse.svg` (white mark).
The whole `brand/` directory also deploys under `/brand/`.

## OG card copy (exact)

```
Hyperpass
Sign in with your passkey.
One ID for every Hypersnap app.
```

`og.png` at the site root, 1200x630, referenced by absolute URL in
`og:image` and `twitter:image`. Never a data URL.
