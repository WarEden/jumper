/**
 * jumper projects
 *
 * List all projects.
 */

import { loadCredentials } from '../config.js';
import { getClient } from '../client.js';
import * as output from '../output.js';

export const projectsCommand = {
  name: 'projects',
  description: 'List all projects',
  usage: 'jumper projects',
  aliases: ['project', 'proj'],

  async run(args: string[]): Promise<void> {
    const creds = loadCredentials();
    if (!creds) {
      output.error('Not logged in. Run `jumper login` first.');
      process.exit(1);
    }

    // Check for subcommand
    const subcommand = args[0];

    if (subcommand === 'create') {
      await createProject(args.slice(1));
      return;
    }

    const client = await getClient();
    const projects = await client.listProjects();

    output.header('Projects');

    if (projects.length === 0) {
      output.log('');
      output.dim('  No projects yet. Run `jumper init` to create one.');
      return;
    }

    output.table(
      projects.map((p) => ({
        name: p.name,
        slug: p.slug,
        created: new Date(p.createdAt).toLocaleDateString(),
      })),
      [
        { header: 'Name', key: 'name' },
        { header: 'Slug', key: 'slug' },
        { header: 'Created', key: 'created' },
      ]
    );
  },
};

async function createProject(args: string[]): Promise<void> {
  const name = args[0];
  if (!name) {
    output.error('Project name required: jumper projects create <name>');
    process.exit(1);
  }

  const client = await getClient();
  const project = await client.createProject(name);

  output.success(`Created project: ${project.slug}`);
}
