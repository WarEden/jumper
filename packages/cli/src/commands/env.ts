/**
 * jumper env
 *
 * Manage environments.
 */

import { loadCredentials, loadProjectConfig, saveProjectConfig } from '../config.js';
import { getClient } from '../client.js';
import * as output from '../output.js';

export const envCommand = {
  name: 'env',
  description: 'Show or switch environment',
  usage: 'jumper env [name]',
  aliases: ['environment'],

  async run(args: string[]): Promise<void> {
    const creds = loadCredentials();
    if (!creds) {
      output.error('Not logged in. Run `jumper login` first.');
      process.exit(1);
    }

    const projectConfig = loadProjectConfig();
    if (!projectConfig) {
      output.error('Not in a Jumper project. Run `jumper init` first.');
      process.exit(1);
    }

    const subcommand = args[0];

    // Handle subcommands
    if (subcommand === 'create') {
      await createEnv(projectConfig.project, args[1]);
      return;
    }

    if (subcommand === 'list') {
      await listEnvs(projectConfig.project);
      return;
    }

    // If arg provided, switch environment
    if (subcommand && !subcommand.startsWith('-')) {
      saveProjectConfig({
        ...projectConfig,
        defaultEnvironment: subcommand,
      });
      output.success(`Switched to environment: ${subcommand}`);
      return;
    }

    // Show current environment and list all
    output.header(`Project: ${projectConfig.project}`);
    output.log('');
    output.info(`Current environment: ${projectConfig.defaultEnvironment}`);
    output.log('');

    await listEnvs(projectConfig.project);
  },
};

async function listEnvs(projectSlug: string): Promise<void> {
  const client = await getClient();
  const envs = await client.listEnvironments(projectSlug);

  const projectConfig = loadProjectConfig();
  const currentEnv = projectConfig?.defaultEnvironment;

  output.log('Available environments:');
  for (const env of envs) {
    const marker = env.name === currentEnv ? ' (current)' : '';
    output.log(`  • ${env.name}${marker}`);
  }
}

async function createEnv(projectSlug: string, name?: string): Promise<void> {
  if (!name) {
    output.error('Environment name required: jumper env create <name>');
    process.exit(1);
  }

  const client = await getClient();
  await client.createEnvironment(projectSlug, name);

  output.success(`Created environment: ${name}`);
}
