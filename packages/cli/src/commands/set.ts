/**
 * jumper set
 *
 * Set a secret value.
 */

import { loadCredentials, loadProjectConfig, getEnvConfig } from '../config.js';
import { getClient } from '../client.js';
import * as output from '../output.js';

export const setCommand = {
  name: 'set',
  description: 'Set a secret value',
  usage: 'jumper set <KEY> [value]',
  aliases: ['add'],

  async run(args: string[]): Promise<void> {
    const creds = loadCredentials();
    if (!creds) {
      output.error('Not logged in. Run `jumper login` first.');
      process.exit(1);
    }

    const projectConfig = loadProjectConfig();
    const envConfig = getEnvConfig();

    const project = envConfig.project || projectConfig?.project;
    const env = envConfig.env || projectConfig?.defaultEnvironment || 'development';

    if (!project) {
      output.error('Not in a Jumper project. Run `jumper init` first.');
      process.exit(1);
    }

    const key = args[0];
    if (!key) {
      output.error('Secret key required: jumper set <KEY> [value]');
      process.exit(1);
    }

    // Validate key format
    if (!/^[A-Z][A-Z0-9_]*$/.test(key)) {
      output.warn('Secret keys are typically UPPER_SNAKE_CASE');
    }

    // Get value from args or prompt
    let value = args.slice(1).join(' ');
    if (!value) {
      value = await output.secret(`Enter value for ${key}: `);
    }

    if (!value) {
      output.error('Value is required');
      process.exit(1);
    }

    const client = await getClient();

    const spinner = output.spinner('Setting secret...');
    try {
      await client.setSecret(project, env, key, value);
      spinner.stop();
      output.success(`Set ${key} in ${project}/${env}`);
    } catch (err) {
      spinner.stop();
      output.error(`Failed to set secret: ${(err as Error).message}`);
      process.exit(1);
    }
  },
};
