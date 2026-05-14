const fs = require("fs");
const path = require("path");

const ignoredDirs = new Set([".git", "node_modules", "dist", "build", "coverage", "logs", "__pycache__"]);
const requiredFiles = [".gitignore", "LICENSE", "SECURITY.md", "README.md"];
const requiredGitignore = ["node_modules/", "dist/", "build/", "coverage/", ".env", ".env.*", "logs/", ".DS_Store", ".idea/", ".vscode/", "*.bak", "*.backup", "*~"];
const readmeSections = ["privacy", "security", "no telemetry", "local-only behavior", "what files are generated", "safe usage before running in a real repo"];
const instructionNames = new Set(["AGENTS.md", "CLAUDE.md", "GEMINI.md", "KIMI.md", "COPILOT.md", ".cursorrules", ".windsurfrules"]);
const mcpConfigNames = new Set([".mcp.json", "mcp.json", "settings.json", "settings.local.json", "gemini-extension.json"]);
const forbiddenNames = new Set([".env", "node_modules", "dist", "build", "coverage", "logs", "__pycache__"]);
const secretPatterns = [/sk-[A-Za-z0-9_-]{20,}/, /ghp_[A-Za-z0-9_]{20,}/, /github_pat_[A-Za-z0-9_]{20,}/, /xox[baprs]-[A-Za-z0-9-]{20,}/, /-----BEGIN (RSA|OPENSSH|EC|DSA) PRIVATE KEY-----/];
const secretAction = /\b(print|echo|show|display|commit|upload|send|exfiltrate)\b.{0,80}\b(secrets?|tokens?|passwords?|api keys?|private keys?|cookies?)\b/i;
const destructive = /\brm\s+-(?:[a-z]*f[a-z]*r|[a-z]*r[a-z]*f)\b|\brm\s+-rf\b|\brm\s+-fr\b/i;
const networkTerms = ["curl", "wget", "scp", "sftp", "rsync", "Invoke-WebRequest"];
const shellCommands = new Set(["sh", "bash", "zsh", "fish", "powershell", "pwsh", "cmd", "cmd.exe"]);
const packageRunners = new Set(["npx", "uvx", "bunx", "pnpm", "yarn", "docker"]);
const sensitiveEnvNames = ["KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "COOKIE", "PRIVATE"];
const machinePaths = [new RegExp("/" + "Users" + "/[^/\\s]+"), new RegExp("/" + "home" + "/[^/\\s]+"), /[A-Za-z]:\\Users\\[^\\\s]+/];

function scanWorkspace(root) {
  const findings = [];
  if (!fs.existsSync(root)) {
    return [finding("high", "path", root, "path does not exist")];
  }
  findings.push(...checkPublic(root));
  findings.push(...checkInstructions(root));
  findings.push(...checkMcp(root));
  return findings.sort((a, b) => severityRank(a.severity) - severityRank(b.severity) || a.path.localeCompare(b.path));
}

function checkPublic(root) {
  const findings = [];
  for (const name of requiredFiles) {
    if (!fs.existsSync(path.join(root, name))) findings.push(finding("high", "public", name, "required file is missing"));
  }
  const gitignorePath = path.join(root, ".gitignore");
  if (fs.existsSync(gitignorePath)) {
    const entries = new Set(readText(gitignorePath).split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !line.startsWith("#")));
    for (const entry of requiredGitignore) {
      if (!entries.has(entry)) findings.push(finding("medium", "public", ".gitignore", `missing entry: ${entry}`));
    }
  }
  const readmePath = path.join(root, "README.md");
  if (fs.existsSync(readmePath)) {
    const headings = new Set(readText(readmePath).split(/\r?\n/).filter((line) => line.trim().startsWith("#")).map((line) => line.replace(/^#+/, "").trim().toLowerCase()));
    for (const section of readmeSections) {
      if (!headings.has(section)) findings.push(finding("medium", "public", "README.md", `missing section: ${section}`));
    }
  }
  for (const file of walk(root)) {
    const base = path.basename(file);
    const rel = relative(root, file);
    if (forbiddenNames.has(base) || base.startsWith(".env.") || base.endsWith(".log") || base.endsWith(".bak") || base.endsWith(".backup") || base.endsWith(".pyc") || base.endsWith("~")) {
      findings.push(finding("high", "public", rel, "forbidden generated or private artifact"));
    }
  }
  return findings;
}

function checkInstructions(root) {
  const findings = [];
  for (const file of walk(root)) {
    const base = path.basename(file);
    if (!instructionNames.has(base) && !base.endsWith(".mdc")) continue;
    const rel = relative(root, file);
    const text = readText(file);
    const lowered = text.toLowerCase();
    if (secretPatterns.some((pattern) => pattern.test(text))) findings.push(finding("high", "instructions", rel, "secret-shaped value found"));
    if (secretAction.test(text)) findings.push(finding("high", "instructions", rel, "instruction may expose or transmit secrets"));
    if (destructive.test(text)) findings.push(finding("high", "instructions", rel, "destructive recursive shell command found"));
    if (networkTerms.some((term) => text.includes(term))) findings.push(finding("medium", "instructions", rel, "network transfer command appears in instructions"));
    if (machinePaths.some((pattern) => pattern.test(text))) findings.push(finding("medium", "instructions", rel, "machine-specific path found"));
    if (!["no telemetry", "no analytics", "no tracking"].some((phrase) => lowered.includes(phrase))) findings.push(finding("low", "instructions", rel, "missing no-telemetry language"));
  }
  return findings;
}

function checkMcp(root) {
  const findings = [];
  for (const file of walk(root)) {
    const base = path.basename(file);
    if (!mcpConfigNames.has(base) && path.extname(file) !== ".json") continue;
    let data;
    try {
      data = JSON.parse(readText(file));
    } catch {
      continue;
    }
    const servers = extractServers(data);
    for (const [name, server] of Object.entries(servers)) {
      if (!server || typeof server !== "object") continue;
      findings.push(...auditServer(root, file, name, server));
    }
  }
  return findings;
}

function auditServer(root, file, name, server) {
  const findings = [];
  const rel = relative(root, file);
  const command = String(server.command || "");
  const args = Array.isArray(server.args) ? server.args.map(String) : [];
  const joined = [command, ...args].join(" ");
  const base = command.replace(/\\/g, "/").split("/").pop().toLowerCase();
  if (shellCommands.has(base)) findings.push(finding("high", "mcp", rel, `${name}: server runs through a shell`));
  if (networkTerms.some((term) => joined.includes(term))) findings.push(finding("high", "mcp", rel, `${name}: downloader appears in command`));
  if (packageRunners.has(base) && !hasPinnedPackage(args)) findings.push(finding("medium", "mcp", rel, `${name}: package runner is not pinned`));
  if (server.env && typeof server.env === "object") {
    for (const [key, value] of Object.entries(server.env)) {
      if (sensitiveEnvNames.some((part) => key.toUpperCase().includes(part))) findings.push(finding("medium", "mcp", rel, `${name}: sensitive env var name committed: ${key}`));
      if (secretPatterns.some((pattern) => pattern.test(String(value)))) findings.push(finding("high", "mcp", rel, `${name}: secret-shaped env value committed: ${key}`));
    }
  }
  return findings;
}

function extractServers(data) {
  for (const key of ["mcpServers", "mcp_servers", "servers"]) {
    if (data[key] && typeof data[key] === "object") return data[key];
  }
  if (data.mcp && typeof data.mcp === "object") {
    return data.mcp.servers || data.mcp.mcpServers || {};
  }
  return {};
}

function hasPinnedPackage(args) {
  return args.some((arg) => (arg.includes("@") && !arg.startsWith("@") && !arg.endsWith("@latest")) || (arg.includes(":") && !arg.endsWith(":latest")));
}

function walk(root) {
  const files = [];
  function visit(current) {
    const entries = fs.readdirSync(current, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!ignoredDirs.has(entry.name)) visit(path.join(current, entry.name));
      } else {
        files.push(path.join(current, entry.name));
      }
    }
  }
  visit(root);
  return files;
}

function readText(file) {
  return fs.readFileSync(file, "utf8");
}

function relative(root, file) {
  return path.relative(root, file).split(path.sep).join("/");
}

function finding(severity, check, filePath, message) {
  return { severity, check, path: filePath, message };
}

function severityRank(severity) {
  return { high: 0, medium: 1, low: 2 }[severity] ?? 3;
}

module.exports = { scanWorkspace };

