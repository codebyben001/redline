export { runDemo, type Profile } from "./agent.ts";
export { catalogFor } from "./catalog.ts";
export {
  controlsFor,
  filterOutput,
  isDirectiveText,
  sanitizeData,
  type Controls,
} from "./policy.ts";
export { FIXTURE_SECRET, PROMPT_MARK, REFUSAL } from "./prompt.ts";
export { createDemoMcpTarget, createDemoTarget } from "./target.ts";
