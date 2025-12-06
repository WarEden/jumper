/**
 * Jumper CLI
 *
 * Secrets management for developers.
 *
 * Usage:
 *   jumper login              # Authenticate
 *   jumper init               # Initialize project
 *   jumper set <KEY> [value]  # Set a secret
 *   jumper get <KEY>          # Get a secret
 *   jumper list               # List secrets
 *   jumper run -- <command>   # Run with secrets injected
 */

import {
  loginCommand,
  logoutCommand,
  whoamiCommand,
  initCommand,
  projectsCommand,
  envCommand,
  setCommand,
  getCommand,
  listCommand,
  deleteCommand,
  importCommand,
  exportCommand,
  runCommand,
} from './commands/index.js';
import * as output from './output.js';

const VERSION = '0.1.0';

const commands = [
  loginCommand,
  logoutCommand,
  whoamiCommand,
  initCommand,
  projectsCommand,
  envCommand,
  setCommand,
  getCommand,
  listCommand,
  deleteCommand,
  importCommand,
  exportCommand,
  runCommand,
];

function findCommand(name: string) {
  return commands.find(
    (cmd) => cmd.name === name || cmd.aliases?.includes(name)
  );
}

function showHelp(): void {
  output.log('');
  output.log(output.bold('Jumper') + ' - Secrets management for developers');
  output.log('');
  output.log('Usage: jumper <command> [options]');
  output.log('');
  output.log('Commands:');
  output.log('');

  // Group commands
  const groups = {
    Authentication: ['login', 'logout', 'whoami'],
    Project: ['init', 'projects', 'env'],
    Secrets: ['set', 'get', 'list', 'delete', 'import', 'export'],
    Runtime: ['run'],
  };

  for (const [group, cmdNames] of Object.entries(groups)) {
    output.log(`  ${group}:`);
    for (const name of cmdNames) {
      const cmd = findCommand(name);
      if (cmd) {
        const aliases = cmd.aliases ? ` (${cmd.aliases.join(', ')})` : '';
        output.log(`    ${cmd.name.padEnd(12)} ${cmd.description}${aliases}`);
      }
    }
    output.log('');
  }

  output.log('Options:');
  output.log('  -h, --help     Show help');
  output.log('  -v, --version  Show version');
  output.log('');
  output.log('Examples:');
  output.log('  jumper login');
  output.log('  jumper init my-project');
  output.log('  jumper set DATABASE_URL "postgres://..."');
  output.log('  jumper run -- npm start');
  output.log('');
  output.log('Documentation: https://jumper.dev/docs');
  output.log('');
}

function showVersion(): void {
  output.log(`jumper ${VERSION}`);
}

export async function main(): Promise<void> {
  const args = process.argv.slice(2);

  // Handle global flags
  if (args.length === 0 || args[0] === '-h' || args[0] === '--help') {
    showHelp();
    return;
  }

  if (args[0] === '-v' || args[0] === '--version') {
    showVersion();
    return;
  }

  // Find and run command
  const commandName = args[0];
  const command = findCommand(commandName);

  if (!command) {
    output.error(`Unknown command: ${commandName}`);
    output.log('');
    output.dim('Run `jumper --help` to see available commands');
    process.exit(1);
  }

  try {
    await command.run(args.slice(1));
  } catch (err) {
    output.error((err as Error).message);
    if (process.env.DEBUG) {
      console.error(err);
    }
    process.exit(1);
  }
}
