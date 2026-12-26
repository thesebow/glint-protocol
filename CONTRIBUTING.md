# Contributing to Glint Protocol

Thank you for contributing to `glint-protocol`!

## Development Setup

1. Ensure Node.js `>= 22.0.0` is installed.
2. Fork and clone the repository.
3. Install dependencies and enable git hooks:
   ```bash
   npm install
   npm run hooks:install
   ```

## Standards

- Keep `src/index.ts` and all core modules strictly runtime-agnostic (standard Web APIs only, zero runtime dependencies).
- Any change to wire behavior MUST update [SPEC.md](./SPEC.md) and [conformance/vectors.json](./conformance/vectors.json).
- All bug fixes and security changes MUST include regression tests.
- Run the full check suite before opening a pull request:
  ```bash
  npm run check
  ```

## Pull Request Checklist

- Clear, scoped commits and PR description explaining the problem and solution.
- `npm run check` passes locally with zero warnings or errors.
- No secrets, credentials, or debug statements committed.
- Documentation and specification updated where applicable.
