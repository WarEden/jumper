/**
 * CLI Output Utilities
 *
 * Consistent formatting for CLI output.
 */

// ============================================================================
// Colors (ANSI escape codes)
// ============================================================================

const colors = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',

  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  white: '\x1b[37m',

  bgRed: '\x1b[41m',
  bgGreen: '\x1b[42m',
  bgYellow: '\x1b[43m',
};

function colorize(text: string, ...codes: string[]): string {
  if (process.env.NO_COLOR || !process.stdout.isTTY) {
    return text;
  }
  return codes.join('') + text + colors.reset;
}

// ============================================================================
// Output Functions
// ============================================================================

export function log(message: string): void {
  console.log(message);
}

export function success(message: string): void {
  console.log(colorize('✓', colors.green) + ' ' + message);
}

export function error(message: string): void {
  console.error(colorize('✗', colors.red) + ' ' + message);
}

export function warn(message: string): void {
  console.warn(colorize('!', colors.yellow) + ' ' + message);
}

export function info(message: string): void {
  console.log(colorize('ℹ', colors.blue) + ' ' + message);
}

export function dim(message: string): void {
  console.log(colorize(message, colors.dim));
}

export function bold(text: string): string {
  return colorize(text, colors.bold);
}

export function header(title: string): void {
  console.log();
  console.log(colorize(title, colors.bold, colors.cyan));
  console.log(colorize('─'.repeat(title.length), colors.dim));
}

// ============================================================================
// Tables
// ============================================================================

export interface TableColumn {
  header: string;
  key: string;
  width?: number;
  align?: 'left' | 'right';
}

export function table<T extends Record<string, unknown>>(
  data: T[],
  columns: TableColumn[]
): void {
  if (data.length === 0) {
    dim('  (no data)');
    return;
  }

  // Calculate column widths
  const widths = columns.map((col) => {
    if (col.width) return col.width;
    const headerLen = col.header.length;
    const maxDataLen = Math.max(...data.map((row) => String(row[col.key] ?? '').length));
    return Math.max(headerLen, maxDataLen);
  });

  // Print header
  const headerRow = columns
    .map((col, i) => col.header.padEnd(widths[i]))
    .join('  ');
  console.log(colorize(headerRow, colors.bold));
  console.log(colorize(widths.map((w) => '─'.repeat(w)).join('──'), colors.dim));

  // Print rows
  for (const row of data) {
    const rowStr = columns
      .map((col, i) => {
        const value = String(row[col.key] ?? '');
        return col.align === 'right' ? value.padStart(widths[i]) : value.padEnd(widths[i]);
      })
      .join('  ');
    console.log(rowStr);
  }
}

// ============================================================================
// Key-Value Display
// ============================================================================

export function keyValue(pairs: Record<string, string | number | boolean | null | undefined>): void {
  const maxKeyLen = Math.max(...Object.keys(pairs).map((k) => k.length));

  for (const [key, value] of Object.entries(pairs)) {
    const formattedKey = colorize(key.padEnd(maxKeyLen), colors.dim);
    const formattedValue = value === null || value === undefined ? colorize('(not set)', colors.dim) : String(value);
    console.log(`  ${formattedKey}  ${formattedValue}`);
  }
}

// ============================================================================
// Spinner (simple)
// ============================================================================

const spinnerFrames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

export function spinner(message: string): { stop: (finalMessage?: string) => void } {
  if (!process.stdout.isTTY) {
    console.log(message);
    return { stop: () => {} };
  }

  let frameIndex = 0;
  const interval = setInterval(() => {
    process.stdout.write(`\r${colorize(spinnerFrames[frameIndex], colors.cyan)} ${message}`);
    frameIndex = (frameIndex + 1) % spinnerFrames.length;
  }, 80);

  return {
    stop(finalMessage?: string) {
      clearInterval(interval);
      process.stdout.write('\r' + ' '.repeat(message.length + 4) + '\r');
      if (finalMessage) {
        console.log(finalMessage);
      }
    },
  };
}

// ============================================================================
// Prompts (simple stdin reading)
// ============================================================================

import * as readline from 'node:readline';

export async function prompt(question: string): Promise<string> {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });

  return new Promise((resolve) => {
    rl.question(question, (answer) => {
      rl.close();
      resolve(answer);
    });
  });
}

export async function confirm(question: string, defaultValue = false): Promise<boolean> {
  const hint = defaultValue ? '[Y/n]' : '[y/N]';
  const answer = await prompt(`${question} ${hint} `);

  if (!answer) return defaultValue;
  return answer.toLowerCase().startsWith('y');
}

export async function secret(question: string): Promise<string> {
  const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout,
  });

  return new Promise((resolve) => {
    // Disable echo
    if (process.stdin.isTTY) {
      process.stdin.setRawMode(true);
    }

    process.stdout.write(question);

    let input = '';
    const onData = (char: Buffer) => {
      const c = char.toString();

      if (c === '\n' || c === '\r') {
        process.stdin.removeListener('data', onData);
        if (process.stdin.isTTY) {
          process.stdin.setRawMode(false);
        }
        console.log();
        rl.close();
        resolve(input);
      } else if (c === '\u0003') {
        // Ctrl+C
        process.exit(1);
      } else if (c === '\u007F') {
        // Backspace
        input = input.slice(0, -1);
      } else {
        input += c;
      }
    };

    process.stdin.on('data', onData);
  });
}
