const vscode = require("vscode");
const { scanWorkspace } = require("./scanner");

let output;

function activate(context) {
  output = vscode.window.createOutputChannel("Agentsafe");
  const command = vscode.commands.registerCommand("agentsafe.scanWorkspace", async () => {
    const folders = vscode.workspace.workspaceFolders || [];
    if (folders.length === 0) {
      vscode.window.showWarningMessage("Agentsafe: open a workspace folder before scanning.");
      return;
    }

    output.clear();
    output.appendLine("Agentsafe scan started.");
    let total = 0;
    for (const folder of folders) {
      const findings = scanWorkspace(folder.uri.fsPath);
      output.appendLine("");
      output.appendLine(folder.uri.fsPath);
      if (findings.length === 0) {
        output.appendLine("  no findings");
      }
      for (const finding of findings) {
        total += 1;
        output.appendLine(`  ${finding.severity}: ${finding.check}: ${finding.path}: ${finding.message}`);
      }
    }
    output.show(true);
    const message = total === 0 ? "Agentsafe: no findings." : `Agentsafe: ${total} finding(s).`;
    vscode.window.showInformationMessage(message);
  });
  context.subscriptions.push(command, output);
}

function deactivate() {}

module.exports = { activate, deactivate };

