# README assets

Everything here is generated. Regenerate it instead of editing by hand.

| File | Source | Regenerate |
| --- | --- | --- |
| `banner-*.svg`, `features-*.svg`, `how-it-works-*.svg`, `divider-*.svg` | `scripts/svg.mjs` | Step 1 |
| `demo.webp`, `demo.mp4`, `screenshots/*.png`, `../social-preview.png` | `scripts/demo.sh` (`demo.mjs`, `social.mjs`) | Step 2 |

## 1. SVGs

```sh
docker run --rm -v "$PWD:/r" -w /r node:22-alpine sh -c \
  "node .github/assets/scripts/svg.mjs && npx --yes svgo@4 --config .github/assets/svgo.config.mjs .github/assets/*.svg"
```

Elements are authored in their final state and animate in from hidden, so
`prefers-reduced-motion` shows the finished frame. Only `opacity`, `transform` and
`stroke-dashoffset` are animated. `svgo.config.mjs` keeps the `<style>` blocks intact. Each file must stay under 1 MB.

The banner embeds `ui/logo.svg`; `ui/favicon.svg` is the same creature's head for small sizes.

## 2. Demo, screenshots, social preview

```sh
.github/assets/scripts/demo.sh            # builds the image from this repo
.github/assets/scripts/demo.sh <image>    # or uses an existing image
```

The script starts a throwaway Docker engine (`docker:dind`) with sample containers and rdockr on a
private network, records a walkthrough with Playwright (a drawn cursor follows the mouse), converts it
with ffmpeg and renders `social-preview.png` from the banner's static frame. It removes its containers,
network and volume when it ends. The **README assets** workflow runs both steps and opens a pull request.

After regenerating, upload `demo.mp4` to a GitHub comment and paste the `user-attachments` URL into the
placeholder comment in the README hero section.

The screenshots show the dark theme, the UI default.
