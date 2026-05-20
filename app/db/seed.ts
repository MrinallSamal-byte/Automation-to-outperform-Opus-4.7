import { getDb } from "../api/queries/connection";
import { modelConfigs } from "./schema";
import { DEFAULT_MODEL_CONFIGS } from "../api/services/default-model-configs";

async function seed() {
  const db = getDb();
  console.log("Seeding default model configurations...");

  for (const config of DEFAULT_MODEL_CONFIGS) {
    await db.insert(modelConfigs)
      .values(config)
      .onDuplicateKeyUpdate({
        set: {
          modelName: config.modelName,
          tier: config.tier,
          priority: config.priority,
          contextWindow: config.contextWindow,
        },
      });
  }

  console.log(`Seeded ${DEFAULT_MODEL_CONFIGS.length} model configurations.`);
  console.log("Done.");
  process.exit(0);
}

seed();
