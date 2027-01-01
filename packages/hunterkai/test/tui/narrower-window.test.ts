/** The screen after the window was made narrower. */

import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { describe, it } from 'node:test';

import { eraseWhenNarrower } from '../../src/tui/narrower-window.js';

class Terminal extends EventEmitter {
  columns: number | undefined = 80;
  readonly log: string[] = [];

  write = (text: string | Uint8Array): boolean => {
    this.log.push(JSON.stringify(String(text)));
    return true;
  };

  resize(columns: number): void {
    this.columns = columns;
    this.emit('resize');
  }
}

describe('a window that is made narrower', () => {
  it('is erased before anything is drawn on it, and only then', () => {
    const terminal = new Terminal();
    terminal.on('resize', () => terminal.log.push('Ink draws'));
    let ours = true;
    const stop = eraseWhenNarrower(terminal, () => ours);
    terminal.resize(60);
    assert.deepEqual(terminal.log.splice(0), [JSON.stringify('\u001b[2J\u001b[H'), 'Ink draws']);
    terminal.resize(60);
    terminal.resize(100);
    assert.deepEqual(terminal.log.splice(0), ['Ink draws', 'Ink draws'], 'no row is broken');
    ours = false;
    terminal.resize(50);
    assert.deepEqual(terminal.log.splice(0), ['Ink draws'], 'the screen is of the program that has it');
    ours = true;
    stop();
    terminal.resize(40);
    assert.deepEqual(terminal.log.splice(0), ['Ink draws']);
  });

  it('does without a width', () => {
    const terminal = new Terminal();
    terminal.columns = undefined;
    eraseWhenNarrower(terminal, () => true);
    terminal.resize(80);
    assert.deepEqual(terminal.log, []);
  });
});
