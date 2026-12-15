# Studio interface

Use the shared tokens in `static/studio.css` for controls, menus, focus, hover and selected states. The action palette is muted green on charcoal. Red indicates serious findings. Avoid orange, gold, blue, purple and gradients. New report styles in `src/report.c` should use the same palette. Existing saved reports keep the styles embedded when they were generated.

Typography uses the platform UI font with locally bundled Inter as a fallback. Use regular text for descriptions, medium weight for labels and semibold for headings. Keep monospace for file paths, addresses, registers and code. Numerical summaries use tabular figures in the UI font.

- Supporting labels: 12px at the default browser font size.
- Body text and controls: 14px.
- Section headings: 20px when the hierarchy requires them.
- Main page headings: 32px.

The CSS uses rem units so browser font settings can scale the interface. Avoid widely spaced uppercase labels and viewport-dependent body text. Wrap secondary details instead of clipping them when text grows. Keep keyboard focus visible and respect reduced-motion preferences.

Reference: [Carbon typography](https://www.carbondesignsystem.com/building-blocks/foundations/typography/overview) distinguishes task-focused product typography from expressive editorial typography. [GOV.UK type scale](https://design-system.service.gov.uk/styles/type-scale/) demonstrates using a consistent size and line-height system. These inform hierarchy and consistency; this interface has its own palette and scale.
