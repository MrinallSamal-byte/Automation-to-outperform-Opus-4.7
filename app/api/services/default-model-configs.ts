export type ModelTier =
  | "semantic_analyst"
  | "pattern_hunter"
  | "strategic_reasoner"
  | "validator";

export type DefaultModelConfig = {
  configKey: string;
  modelName: string;
  tier: ModelTier;
  priority: number;
  timeout: number;
  maxRetries: number;
  contextWindow: number;
  temperature: number;
  isActive: boolean;
};

export const DEFAULT_MODEL_CONFIGS: DefaultModelConfig[] = [
  {
    configKey: "semantic_analyst_primary",
    modelName: "moonshot/kimi-k2-6",
    tier: "semantic_analyst",
    priority: 1,
    timeout: 120,
    maxRetries: 3,
    contextWindow: 2_000_000,
    temperature: 0,
    isActive: true,
  },
  {
    configKey: "pattern_hunter_primary",
    modelName: "deepseek/deepseek-4r-pro",
    tier: "pattern_hunter",
    priority: 1,
    timeout: 120,
    maxRetries: 3,
    contextWindow: 128_000,
    temperature: 0,
    isActive: true,
  },
  {
    configKey: "strategic_reasoner_primary",
    modelName: "anthropic/claude-opus-4-7",
    tier: "strategic_reasoner",
    priority: 1,
    timeout: 120,
    maxRetries: 3,
    contextWindow: 200_000,
    temperature: 0,
    isActive: true,
  },
  {
    configKey: "strategic_reasoner_secondary",
    modelName: "openai/gpt-5-5-max",
    tier: "strategic_reasoner",
    priority: 2,
    timeout: 120,
    maxRetries: 3,
    contextWindow: 256_000,
    temperature: 0,
    isActive: true,
  },
  {
    configKey: "validator_primary",
    modelName: "openai/gpt-5-5-max",
    tier: "validator",
    priority: 1,
    timeout: 120,
    maxRetries: 3,
    contextWindow: 256_000,
    temperature: 0,
    isActive: true,
  },
  {
    configKey: "validator_secondary",
    modelName: "anthropic/claude-opus-4-7",
    tier: "validator",
    priority: 2,
    timeout: 120,
    maxRetries: 3,
    contextWindow: 200_000,
    temperature: 0,
    isActive: true,
  },
];

export function getDefaultModelConfig(configKey: string) {
  return DEFAULT_MODEL_CONFIGS.find((config) => config.configKey === configKey);
}
