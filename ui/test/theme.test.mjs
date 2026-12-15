import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const css = readFileSync(new URL('../theme.css', import.meta.url), 'utf8');
const AXES = {
  surface: ['dark', 'light'], sidebar: ['light', 'dark', 'tinted', 'bordered'], bar: ['solid', 'white', 'dark'], density: ['compact', 'regular'],
  table: ['lined', 'zebra', 'boxed'],
  'login-layout': ['card', 'split-left', 'split-right', 'dark-full', 'banner', 'minimal', 'sidebar', 'terminal', 'framed', 'stacked'],
  field: ['outlined', 'filled', 'underline'], bg: ['plain', 'dots', 'grid', 'stripe'], button: ['block', 'pill', 'square'],
};

test('theme.css has a rule for every axis value and a default token per axis', () => {
  for (const [axis, values] of Object.entries(AXES)) {
    assert.match(css, new RegExp(`--theme-${axis}:\\s*(${values.join('|')});`), `default for ${axis}`);
    for (const v of values) assert.ok(css.includes(`[data-${axis}="${v}"]`), `${axis}=${v}`);
  }
});

test('every candidate font is self-hosted', () => {
  for (const f of ['Inter', 'IBM Plex Sans', 'Source Sans 3', 'Roboto Condensed', 'Space Grotesk']) {
    assert.ok(css.includes(`font-family: "${f}"`), f);
  }
  for (const url of css.matchAll(/url\(([^)]+)\)/g)) readFileSync(new URL(`../${url[1]}`, import.meta.url));
});

test('faceplate axis is gone and dark surface is the default', () => {
  assert.ok(!/faceplate/.test(css));
  assert.match(css, /--theme-surface:\s*dark;/);
});
