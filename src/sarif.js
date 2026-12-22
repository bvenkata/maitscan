// SARIF 2.1.0, the format GitHub code scanning and most editors import.
const SARIF_LEVEL = { Critical: "error", High: "error", Medium: "warning", Low: "note" };
const SARIF_SCORE = { Critical: "9.5", High: "8.0", Medium: "5.0", Low: "2.0" };

export function toSarif(result) {
  const rules = new Map();
  for (const f of result.findings) if (!rules.has(f.rule)) {
    const dependency = f.rule === "vulnerable-dependency";
    rules.set(f.rule, {
      id: f.rule,
      shortDescription: { text: dependency ? "Dependency with a known vulnerability" : f.title },
      help: { text: dependency ? "Upgrade to a fixed version." : f.fix },
      // Findings are sorted, so the first one carries the rule's highest severity.
      properties: { tags: ["security"], "security-severity": SARIF_SCORE[f.severity] }
    });
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [{
      tool: { driver: { name: "MaitScan", rules: [...rules.values()] } },
      results: result.findings.map(f => ({
        ruleId: f.rule,
        level: SARIF_LEVEL[f.severity],
        message: { text: f.line ? `${f.title}. ${f.fix}` : `${f.title} (${f.code}). ${f.fix}` },
        locations: [{ physicalLocation: {
          artifactLocation: { uri: f.path.split("/").map(encodeURIComponent).join("/") },
          region: { startLine: f.line || 1 }
        } }]
      }))
    }]
  };
}
