# Sentinel Loop

Sentinel Loop is a Vite, React, Hono, tRPC, and Drizzle app for a multi-model security analysis pipeline. It simulates the complete agent workflow locally and can use MySQL plus Kimi OAuth when deployment environment variables are provided.

## What It Does

- Starts repository security pipeline runs.
- Runs reconnaissance, threat analysis, remediation, ICL consensus cycles, sandbox verification, and commit finalization.
- Tracks vulnerability candidates, proposed patches, verification gates, sandbox logs, and immutable audit entries.
- Provides model-tier routing with default fallback chains.
- Supports a local in-memory demo mode when `DATABASE_URL`, `APP_ID`, or `APP_SECRET` are not configured.

## Local Development

```bash
npm install
npm run dev
```

The app runs on `http://localhost:3000`.

Without environment variables, the app uses:

- in-memory data storage
- a demo admin user
- simulated model responses
- simulated sandbox execution

No database or Kimi OAuth setup is required for this local demo path.

## Production Setup

Create `.env` from `.env.example`, then provide:

- `DATABASE_URL`
- `APP_ID`
- `APP_SECRET`
- `KIMI_AUTH_URL`
- `KIMI_OPEN_URL`
- `VITE_KIMI_AUTH_URL`
- `VITE_APP_ID`

Then run:

```bash
npm run db:push
npm run build
npm run start
```

## Main Scripts

- `npm run dev` starts Vite with the Hono API.
- `npm run check` runs TypeScript project checks.
- `npm run lint` runs ESLint.
- `npm run build` builds the frontend and server bundle.
- `npm run db:push` applies the Drizzle schema.
