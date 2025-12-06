/**
 * CLI Commands
 *
 * All available commands for the Jumper CLI.
 */

export { loginCommand } from './login.js';
export { logoutCommand } from './logout.js';
export { whoamiCommand } from './whoami.js';
export { initCommand } from './init.js';
export { projectsCommand } from './projects.js';
export { envCommand } from './env.js';
export { setCommand } from './set.js';
export { getCommand } from './get.js';
export { listCommand } from './list.js';
export { deleteCommand } from './delete.js';
export { importCommand } from './import.js';
export { exportCommand } from './export.js';
export { runCommand } from './run.js';

export interface Command {
  name: string;
  description: string;
  usage?: string;
  aliases?: string[];
  run: (args: string[]) => Promise<void>;
}

export const commands: Command[] = [];

export function registerCommand(cmd: Command): void {
  commands.push(cmd);
}

export function findCommand(name: string): Command | undefined {
  return commands.find(
    (cmd) => cmd.name === name || cmd.aliases?.includes(name)
  );
}
