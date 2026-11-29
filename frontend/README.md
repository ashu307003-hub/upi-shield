# UPI Shield web app

The web app uses Next.js Pages Router. Keep route entry points in `pages/`, shared
UI in `components/`, and application logic outside the route files:

- `lib/api/` contains endpoint clients grouped by domain. Add new API calls to
  the matching domain module instead of calling `fetch` from a page.
- `lib/api/client.ts` owns API URL construction, JSON/blob responses, and
  consistent HTTP error reporting through `ApiError`.
- `lib/auth-context.tsx` owns the shared signed-in analyst state and its hook.
- `styles/` contains global presentation styles.

Pages should handle user interaction and page-specific state; reusable
business/data logic belongs in `lib/`. Keep API response types close to the
domain client or the page that consumes them, and preserve explicit loading and
error states when handling requests.

The Terms of Service and Privacy Policy pages are drafts. Confirm the operator,
provider, contact, jurisdiction, and evidence-retention details and obtain
appropriate review before presenting them as final policies.

## Environment

Set `NEXT_PUBLIC_API_URL` to the root URL of the trusted UPI Shield API before
building or running the app. Copy `.env.example` to `.env.local` for local
development. This variable is public and is embedded in the browser bundle;
never put credentials or private keys in `NEXT_PUBLIC_*` variables.
