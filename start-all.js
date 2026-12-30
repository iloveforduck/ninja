#!/usr/bin/env node
// start-all.js — اجرای همزمان Unit 1 و Unit 2 در یک کنتینر
import { spawn } from 'child_process';
import path from 'path';

const __dirname = path.resolve();

const unit1 = spawn('node', ['server.js'], {
  cwd: __dirname,
  stdio: 'inherit',
  env: { ...process.env, PORT: '3000' }
});

const unit2 = spawn('node', ['server2.js'], {
  cwd: __dirname,
  stdio: 'inherit',
  env: { ...process.env, PORT: '4000' }
});

unit1.on('exit', (code) => {
  process.stderr.write(`Unit 1 exited with code ${code}\n`);
  unit2.kill();
  process.exit(code || 1);
});

unit2.on('exit', (code) => {
  process.stderr.write(`Unit 2 exited with code ${code}\n`);
  unit1.kill();
  process.exit(code || 1);
});

process.on('SIGINT', () => {
  unit1.kill();
  unit2.kill();
  process.exit(0);
});

process.on('SIGTERM', () => {
  unit1.kill();
  unit2.kill();
  process.exit(0);
});
