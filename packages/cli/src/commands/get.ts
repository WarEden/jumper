/**
 * jumper get
 *
 * Get a secret value.
 */

import { loadCredentials, loadProjectConfig, getEnvConfig } from '../config.js';
import { getClient } from '../client.js';
import * as output from '../output.js';

export const getCommand = {
  name: 'get',
  description: 'Get a secret value',
  usage: 'jumper get <KEY>',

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
      output.error('Secret key required: jumper get <KEY>');
      process.exit(1);
    }

    const client = await getClient();

    try {
      const value = await client.getSecret(project, env, key);

      if (value === null) {
        output.error(`Secret "${key}" not found in ${project}/${env}`);
        process.exit(1);
      }

      // Output just the value (for piping)
      console.log(value);
    } catch (err) {
      output.error(`Failed to get secret: ${(err as Error).message}`);
      process.exit(1);
    }
  },
};
