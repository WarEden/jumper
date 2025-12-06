/**
 * jumper run
 *
 * Run a command with secrets injected as environment variables.
 * This is the core value proposition of Jumper!
 */

import { spawn } from 'node:child_process';
import { loadCredentials, loadProjectConfig, getEnvConfig } from '../config.js';
import { getClient } from '../client.js';
import * as output from '../output.js';

export const runCommand = {
  name: 'run',
  description: 'Run command with secrets injected',
  usage: 'jumper run [-e env] -- <command>',

  async run(args: string[]): Promise<void> {
    const creds = loadCredentials();
    if (!creds) {
      output.error('Not logged in. Run `jumper login` first.');
      process.exit(1);
    }

    const projectConfig = loadProjectConfig();
    const envConfig = getEnvConfig();

    const project = envConfig.project || projectConfig?.project;
    let env = envConfig.env || projectConfig?.defaultEnvironment || 'development';

    if (!project) {
      output.error('Not in a Jumper project. Run `jumper init` first.');
      process.exit(1);
    }

    // Parse args - find the -- separator
    let commandArgs: string[] = [];
    let foundSeparator = false;

    for (let i = 0; i < args.length; i++) {
      if (args[i] === '--') {
        foundSeparator = true;
        commandArgs = args.slice(i + 1);
        break;
      }

      // Handle -e or --env flag
      if (args[i] === '-e' || args[i] === '--env') {
        env = args[i + 1];
        i++; // Skip the value
      } else if (args[i].startsWith('--env=')) {
        env = args[i].slice('--env='.length);
      }
    }

    if (!foundSeparator || commandArgs.length === 0) {
      output.error('Usage: jumper run [-e env] -- <command>');
      output.log('');
      output.dim('Example: jumper run -- npm start');
      output.dim('Example: jumper run -e production -- node server.js');
      process.exit(1);
    }

    const client = await getClient();

    // Fetch secrets
    const spinner = output.spinner(`Loading secrets from ${project}/${env}...`);
    let secrets: Record<string, string>;

    try {
      secrets = await client.exportSecrets(project, env);
      spinner.stop();
    } catch (err) {
      spinner.stop();
      output.error(`Failed to load secrets: ${(err as Error).message}`);
      process.exit(1);
    }

    const secretCount = Object.keys(secrets).length;
    output.dim(`Injecting ${secretCount} secret${secretCount === 1 ? '' : 's'}`);
    output.log('');

    // Prepare environment
    const childEnv = {
      ...process.env,
      ...secrets,
      JUMPER_PROJECT: project,
      JUMPER_ENV: env,
    };

    // Run the command
    const [command, ...cmdArgs] = commandArgs;

    const child = spawn(command, cmdArgs, {
      env: childEnv,
      stdio: 'inherit',
      shell: true,
    });

    child.on('error', (err) => {
      output.error(`Failed to run command: ${err.message}`);
      process.exit(1);
    });

    child.on('exit', (code) => {
      process.exit(code ?? 0);
    });
  },
};
