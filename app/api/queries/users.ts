import type { InsertUser } from "@db/schema";
import { env } from "../lib/env";
import { sentinelStore } from "../services/sentinel-store";

export async function findUserByUnionId(unionId: string) {
  return sentinelStore.findUserByUnionId(unionId);
}

export async function upsertUser(data: InsertUser) {
  const values = { ...data };
  const updateSet: Partial<InsertUser> = {
    lastSignInAt: new Date(),
    ...data,
  };

  if (
    values.role === undefined &&
    values.unionId &&
    values.unionId === env.ownerUnionId
  ) {
    values.role = "admin";
    updateSet.role = "admin";
  }

  await sentinelStore.upsertUser({ ...values, ...updateSet });
}
