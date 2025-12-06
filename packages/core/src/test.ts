/**
 * Simple test to verify the core library works.
 * Run with: npx tsx src/test.ts
 */

import { createTestJumper } from './jumper.js';

async function test() {
  console.log('Testing @jumper/core...\n');

  // Create a test instance with in-memory storage
  const jumper = createTestJumper({
    autoLoginUser: {
      id: 'user-123',
      email: 'test@example.com',
      name: 'Test User',
    },
  });

  // Start session (simulates OAuth login)
  console.log('1. Starting session...');
  await jumper.startSession('user-123', 'github', 'github|test123');
  console.log('   ✓ Session started\n');

  // Create a project
  console.log('2. Creating project...');
  const project = await jumper.createProject('My Test App');
  console.log(`   ✓ Created project: ${project.slug}\n`);

  // List projects
  console.log('3. Listing projects...');
  const projects = await jumper.listProjects();
  console.log(`   ✓ Found ${projects.length} project(s)\n`);

  // Set a secret
  console.log('4. Setting secret...');
  await jumper.setSecret('my-test-app', 'development', 'DATABASE_URL', 'postgres://localhost/mydb');
  await jumper.setSecret('my-test-app', 'development', 'API_KEY', 'sk-test-12345');
  console.log('   ✓ Set 2 secrets\n');

  // List secrets
  console.log('5. Listing secrets...');
  const secrets = await jumper.listSecrets('my-test-app', 'development');
  console.log(`   ✓ Found ${secrets.length} secret(s):`);
  for (const s of secrets) {
    console.log(`     - ${s.key} (v${s.version})`);
  }
  console.log('');

  // Get a secret
  console.log('6. Getting secret...');
  const dbUrl = await jumper.getSecret('my-test-app', 'development', 'DATABASE_URL');
  console.log(`   ✓ DATABASE_URL = ${dbUrl}\n`);

  // Export all secrets
  console.log('7. Exporting secrets...');
  const exported = await jumper.exportSecrets('my-test-app', 'development');
  console.log('   ✓ Exported:');
  for (const [key, value] of Object.entries(exported)) {
    console.log(`     ${key}=${value}`);
  }
  console.log('');

  // Delete a secret
  console.log('8. Deleting secret...');
  await jumper.deleteSecret('my-test-app', 'development', 'API_KEY');
  const afterDelete = await jumper.listSecrets('my-test-app', 'development');
  console.log(`   ✓ Deleted API_KEY, ${afterDelete.length} secret(s) remaining\n`);

  console.log('All tests passed! ✓');
}

test().catch(console.error);
