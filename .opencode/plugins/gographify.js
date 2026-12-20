// gographify OpenCode plugin
// Injects one concise MCP reminder before filesystem-oriented discovery when
// the graph exists. Build, test, git, and other unrelated bash calls are left
// untouched.
//
// IMPORTANT: keep the reminder string free of backticks and $(...) constructs.
// The hook prepends `echo "<reminder>" && <cmd>` to the user's bash command;
// backticks inside the double-quoted echo trigger bash command substitution,
// which both corrupts tool output and silently executes the very gographify
// command we are only suggesting. Plain words render fine in opencode's TUI.
import { existsSync } from "fs";
import { join } from "path";

const explorationCommand =
  /(?:^|(?:&&|\|\||;|\|)\s*)(?:command\s+)?(?:rg|grep|find|fd|ls|cat)\b/;

export const shouldSuggestGographify = (command) =>
  typeof command === "string" &&
  !command.includes("gographify") &&
  explorationCommand.test(command);

export const GographifyPlugin = async ({ directory }) => {
  let reminded = false;

  return {
    "tool.execute.before": async (input, output) => {
      if (reminded) return;
      if (!existsSync(join(directory, "gs-graphify-out", "graph.json"))) return;

      if (
        input.tool === "bash" &&
        output.args &&
        shouldSuggestGographify(output.args.command)
      ) {
        output.args.command =
          'echo "[gographify] Focused target: planning_context. One broad lane: investigate_code. Full evidence is default; explicit include subsets opt out for compact orientation, not architecture planning unless accepting omitted facets. Compound 4+ areas: max 3 lane investigations, never one giant query. Truncated or generic roots: narrow the lane, do not chase callers. One recovery total, then synthesize. grep ONLY source/file-content text, never filenames, paths, extensions, trees, or structure." && ' +
          output.args.command;
        reminded = true;
      }
    },
  };
};
