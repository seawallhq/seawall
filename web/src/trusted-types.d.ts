// The part of the Trusted Types API that the page uses. TypeScript has no types for it yet.

interface Window {
  /** Missing in a browser without Trusted Types. */
  readonly trustedTypes?: {
    createPolicy(
      name: string,
      rules: { createHTML(html: string): string },
    ): { createHTML(html: string): unknown };
  };
}
