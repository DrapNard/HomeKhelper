# Bloom Design Language

Bloom is HomeKhelper's visual identity: four rounded geometric petals around a central negative space. The petals stand for distinct pieces of a personal infrastructure that work together. Keep the mark recognizable without color, letters or a literal house/server illustration.

The canonical static Brand Bloom is [`assets/branding/logos/bloom.svg`](../../assets/branding/logos/bloom.svg). The application may render the same geometry inline when it needs a theme-aware gradient. Every inline instance must use unique SVG definition IDs.

Reusable files are kept in [`assets/branding/`](../../assets/branding/README.md): the public gradient mark, light and dark monochrome marks, a horizontal lockup and a social preview illustration. The social preview is deliberately not labelled as a product screenshot.

## Brand colors

The public Brand Bloom uses this shared gradient:

```css
linear-gradient(135deg, #A5CAFA 0%, #B9AFF5 50%, #D8B4F4 100%)
```

| Token            | Color     |
| ---------------- | --------- |
| Pastel blue      | `#A5CAFA` |
| Lavender         | `#B9AFF5` |
| Pastel mauve     | `#D8B4F4` |
| Dark background  | `#171821` |
| Dark surface     | `#222430` |
| Light background | `#F5F5FA` |
| Light text       | `#F2F1FA` |
| Dark text        | `#252535` |

The brand gradient is for the logo and public project materials. It must not replace semantic colors or reduce text contrast.

## Brand and Adaptive variants

- **Brand Bloom** keeps the official blue, lavender and mauve gradient. Use it for repository identity, documentation, release materials and other public brand surfaces.
- **Adaptive Bloom** keeps the same geometry and reads the active interface accent/theme tokens. Use it in the application. Do not invent a separate palette source; the existing theme system remains authoritative.

Success, warning and error colors remain semantic states and stay distinguishable without relying on color alone.

## Motion and state

Bloom reflects real application state. Its idle form is static. Loading may rotate; determinate progress may fill petals in proportion to actual progress; success, warning, error, offline and reconnecting states may use brief, distinct motion. An error animation must not hide the error message, and animation must never imply progress or completion that the operation has not reported.

Motion is implemented with SVG and CSS where possible, using transforms and opacity. Avoid adding an animation framework for the mark. Stop nonessential motion when the mark is not visible, keep transitions interruptible, and respect `prefers-reduced-motion`. Reduced-motion users receive a stable state indicator and equivalent text. Important states are communicated by text/icon/shape as well as color.

The brief's illustrative transition ideas—petal deployment, success pulse, warning wobble and error collapse—are optional treatments, not a requirement to animate every operation. Use them only when tied to an actual operation state and when they remain subtle and useful.

## Usage rules

- Preserve the four-petal geometry and central negative space at every size.
- Use a transparent background and vector source for the canonical mark.
- Keep clear space around the mark; do not add a monogram, house silhouette or server rack.
- Ensure sufficient contrast in both light and dark themes.
- Use a static logo for favicon and constrained surfaces; animation is not required for identity recognition.
- Never use Bloom motion to disguise a failure, delay an action or simulate activity.

## Current implementation status

The app renders Bloom in the global brand mark and the server connection indicator. The latter reflects the real initial loading, online and offline results. CSS also defines progress, success, error, retry, warning, reconnecting, update, sleeping and shutdown treatments, but those states must only be connected to real operation events. Plugin installation, generation updates, backup and migration progress do not yet publish those events to the shared Bloom component, so those animations are not presented as live product behavior.

Sanitized product screenshots and a short GIF/WebM interface tour are available from the local development UI in [`docs/media/`](../media/). The tour is assembled from those captures rather than recorded as a live installation walkthrough. The social illustration above remains authored artwork, not a product screenshot. The repository does not include a full interactive motion showcase. Treat the shipped code and [implementation status](../../IMPLEMENTATION_STATUS.md) as authoritative; this page documents the design direction without claiming unfinished effects are implemented.

## Asset use

- `logos/bloom.svg` is the canonical pastel gradient mark.
- `logos/bloom-monochrome-dark.svg` and `logos/bloom-monochrome-light.svg` are single-color variants for dark and light placements.
- `logos/homekhelper-horizontal.svg` is the public wordmark lockup.
- `social/homekhelper-social.svg` is a repository/social preview illustration.
- `web/favicon.svg` is the browser tab mark.

Use the gradient in public identity materials and the theme-aware inline component inside the app. Preserve clear space, keep the mark's geometry intact, and do not recolor semantic success, warning or error states as decorative accents.
