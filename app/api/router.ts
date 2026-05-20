import { authRouter } from "./auth-router";
import { sentinelRouter } from "./sentinel-router";
import { createRouter, publicQuery } from "./middleware";

export const appRouter = createRouter({
  ping: publicQuery.query(() => ({ ok: true, ts: Date.now() })),
  auth: authRouter,
  sentinel: sentinelRouter,
});

export type AppRouter = typeof appRouter;
