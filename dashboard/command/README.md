Ghost Command: dashboard/command (source). Build: cd dashboard/command && npm ci && npm test && npm run build  (output dashboard/command/dist, not tracked).

## Visual and accessibility tests

`npm run test:visual` takes screenshots of every screen (light, dark, phone) against fixed fake data and a frozen clock (`e2e/fixtures.ts`) and compares them with the committed images in `e2e/*-snapshots`. After an intended design change run `npm run test:visual:update`, look at the changed images, and commit them. `npm run test:a11y` runs axe on every screen in both themes and must report nothing. Both need a browser: `npx playwright install chromium`, or set `PW_CHROME` to an installed Chrome. The images were made on Linux; render on Linux (or in CI) to compare.

## Endpoint reporting threshold

An endpoint counts as reporting when it is active and checked in within the last 10 minutes. Set `VITE_ENDPOINT_FRESH_MINUTES` (1 to 1440) when building to change it; the screens show the number in use.
