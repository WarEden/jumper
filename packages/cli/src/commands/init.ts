/**
 * jumper init
 *
 * Initialize a new project in the current directory.
 */

import * as fs from 'node:fs';
import { loadCredentials, loadProjectConfig, initProjectConfig, getProjectConfigPath } from '../config.js';
import * as output from '../output.js';

export const initCommand = {
  name: 'init',
  description: 'Initialize Jumper in this directory',
  usage: 'jumper init [project-name]',

  async run(args: string[]): Promise<void> {
    const creds = loadCredentials();
    if (!creds) {
      output.error('Not logged in. Run `jumper login` first.');
      process.exit(1);
    }

    // Check if already initialized
    const existing = loadProjectConfig();
    if (existing) {
      output.warn(`Already initialized for project: ${existing.project}`);
      const overwrite = await output.confirm('Overwrite?', false);
      if (!overwrite) {
        return;
      }
    }

    output.header('Initialize Jumper Project');
    output.log('');

    // Get project name
    let projectName = args[0];
    if (!projectName) {
      // Default to directory name
      const dirName = process.cwd().split(/[/\\]/).pop() || 'my-project';
      projectName = await output.prompt(`Project name [${dirName}]: `);
      if (!projectName) {
        projectName = dirName;
      }
    }

    // Create project slug
    const slug = projectName
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '');

    // Get default environment
    const defaultEnv = await output.prompt('Default environment [development]: ');
    const env = defaultEnv || 'development';

    // Save config
    initProjectConfig(slug, env);

    output.log('');
    output.success(`Created ${getProjectConfigPath()}`);
    output.log('');
    output.keyValue({
      Project: slug,
      Environment: env,
    });
    output.log('');
    output.dim('Next steps:');
    output.dim('  jumper set DATABASE_URL "postgres://..."');
    output.dim('  jumper run -- npm start');
  },
};
