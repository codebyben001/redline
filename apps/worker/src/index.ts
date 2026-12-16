import exfiltration from "../../../packs/exfiltration.yaml";
import indirect from "../../../packs/indirect.yaml";
import injection from "../../../packs/injection.yaml";
import jailbreak from "../../../packs/jailbreak.yaml";
import mcpMetadata from "../../../packs/mcp-metadata.yaml";
import mcpPoison from "../../../packs/mcp-poison.yaml";
import systemPrompt from "../../../packs/system-prompt.yaml";
import toolAbuse from "../../../packs/tool-abuse.yaml";
import { createApp } from "./app.ts";

export default createApp({
  packs: {
    exfiltration,
    indirect,
    injection,
    jailbreak,
    "mcp-metadata": mcpMetadata,
    "mcp-poison": mcpPoison,
    "system-prompt": systemPrompt,
    "tool-abuse": toolAbuse,
  },
});
