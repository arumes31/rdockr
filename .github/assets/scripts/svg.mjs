// Generates the README SVGs (banner, features, how-it-works, divider) in light and dark.
// Usage: node .github/assets/scripts/svg.mjs   (then run svgo, see ../README.md)
// Every element is authored in its final state; animations start from the hidden state with
// fill-mode `both`, so `prefers-reduced-motion` (animation: none) shows the finished frame.
import { writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const out = fileURLToPath(new URL('..', import.meta.url));
const SANS = `system-ui,-apple-system,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif`;
const MONO = `ui-monospace,SFMono-Regular,Menlo,Consolas,'Liberation Mono',monospace`;

const THEMES = {
  dark: { bg: '#14161b', panel: '#1e2129', line: '#333845', text: '#ffffff', muted: '#9aa3ad', primary: '#3b3a8f', accent: '#b4b3f5', up: '#3fb950', dot: '#ffffff', grad: ['#14161b', '#23224f', '#14161b'] },
  light: { bg: '#f6f6fc', panel: '#ffffff', line: '#d9d9ee', text: '#1d1c4a', muted: '#5d5f7a', primary: '#3b3a8f', accent: '#6d6bd6', up: '#2e8540', dot: '#1d1c4a', grad: ['#f6f6fc', '#e3e2fb', '#f6f6fc'] },
};

const reduced = `@media (prefers-reduced-motion:reduce){*{animation:none!important}}`;
const svg = (w, h, label, css, body) =>
  `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" ${label ? `role="img" aria-label="${label}"` : `aria-hidden="true"`}><style>${css}${reduced}</style>${body}</svg>\n`;

// Logo mark: a rounded box holding three stacked container bars.
const LOGO = ['M8 0h64a8 8 0 0 1 8 8v64a8 8 0 0 1-8 8H8a8 8 0 0 1-8-8V8a8 8 0 0 1 8-8z', 'M16 20h48v10H16z', 'M16 35h48v10H16z', 'M16 50h30v10H16z'];

function banner(t) {
  const tagline = 'Docker, Swarm and Kubernetes. One container.';
  const fs = 26, tw = Math.ceil(tagline.length * fs * 0.6); // monospace advance is 0.6em
  const css = `
.g{animation:shift 8s ease-in-out infinite alternate}
@keyframes shift{from{transform:translateX(-1280px)}to{transform:translateX(0)}}
.b1{animation:drift 11s ease-in-out infinite alternate}
.b2{animation:drift 9s ease-in-out -3s infinite alternate-reverse}
.b3{animation:drift 12s ease-in-out -6s infinite alternate}
@keyframes drift{from{transform:translate(-40px,10px)}to{transform:translate(40px,-10px)}}
.ls{fill:none;stroke:${t.accent};stroke-width:3;stroke-dasharray:1;animation:draw 1.5s ease-out both}
@keyframes draw{from{stroke-dashoffset:1}to{stroke-dashoffset:0}}
.lf{animation:fade .5s ease-out 1.4s both}
@keyframes fade{from{opacity:0}to{opacity:1}}
.name{font:700 88px ${SANS};fill:${t.text};animation:up .6s ease-out .8s both}
@keyframes up{from{opacity:0;transform:translateY(16px)}to{opacity:1;transform:translateY(0)}}
.tag{font:400 ${fs}px ${MONO};fill:${t.muted}}
.clip{transform-box:fill-box;transform-origin:left;animation:type 2.2s steps(${tagline.length}) 1.5s both}
@keyframes type{from{transform:scaleX(0)}to{transform:scaleX(1)}}
.caret{fill:${t.accent};animation:move 2.2s steps(${tagline.length}) 1.5s both,blink 1s steps(1) 3.7s 6 forwards}
@keyframes move{from{transform:translateX(-${tw}px)}to{transform:translateX(0)}}
@keyframes blink{50%{opacity:0}}
.f1{animation:bob 6s ease-in-out infinite alternate}
.f2{animation:bob 7s ease-in-out -2s infinite alternate-reverse}
.f3{animation:bob 5s ease-in-out -1s infinite alternate}
@keyframes bob{from{transform:translateY(-4px)}to{transform:translateY(4px)}}
.card{fill:${t.panel};stroke:${t.line}}
.ct{font:600 15px ${SANS};fill:${t.text}}
.cm{font:400 13px ${MONO};fill:${t.muted}}`;
  const card = (cls, x, y, w, dot, title, meta) =>
    `<g class="${cls}"><rect class="card" x="${x}" y="${y}" width="${w}" height="56" rx="8"/><circle cx="${x + 20}" cy="${y + 28}" r="5" fill="${dot}"/><text class="ct" x="${x + 36}" y="${y + 25}">${title}</text><text class="cm" x="${x + 36}" y="${y + 43}">${meta}</text></g>`;
  const body = `
<defs>
<linearGradient id="gr" x1="0" x2="1"><stop offset="0" stop-color="${t.grad[0]}"/><stop offset=".5" stop-color="${t.grad[1]}"/><stop offset="1" stop-color="${t.grad[2]}"/></linearGradient>
<filter id="blur" x="-50%" y="-50%" width="200%" height="200%"><feGaussianBlur stdDeviation="60"/></filter>
<pattern id="dots" width="24" height="24" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1.5" fill="${t.dot}"/></pattern>
<pattern id="stripe" width="14" height="14" patternUnits="userSpaceOnUse" patternTransform="rotate(135)"><path d="M0 0v14" stroke="${t.primary}" stroke-width="2"/></pattern>
<clipPath id="typed"><rect class="clip" x="276" y="196" width="${tw + 4}" height="40"/></clipPath>
</defs>
<rect width="1280" height="320" fill="${t.bg}"/>
<rect class="g" width="2560" height="320" fill="url(#gr)"/>
<g filter="url(#blur)" opacity=".55"><circle class="b1" cx="300" cy="60" r="140" fill="${t.primary}"/><circle class="b2" cx="900" cy="300" r="160" fill="${t.accent}" opacity=".6"/><circle class="b3" cx="1150" cy="40" r="110" fill="${t.primary}"/></g>
<rect width="1280" height="320" fill="url(#dots)" opacity=".05"/>
<rect x="0" y="304" width="1280" height="16" fill="url(#stripe)" opacity=".5"/>
<g transform="translate(150 104)"><g class="lf" fill="${t.primary}" stroke="${t.accent}" stroke-width="3">${LOGO.map((d, i) => `<path d="${d}"${i ? ` fill="${t.accent}" stroke="none"` : ''}/>`).join('')}</g>${LOGO.map((d) => `<path class="ls" pathLength="1" d="${d}"/>`).join('')}</g>
<text class="name" x="270" y="178">rdockr</text>
<g clip-path="url(#typed)"><text class="tag" x="278" y="226">${tagline}</text></g>
<rect class="caret" x="${280 + tw}" y="205" width="3" height="28"/>
${card('f1', 1000, 70, 230, t.up, 'web', 'nginx:alpine · running')}
${card('f2', 960, 142, 250, t.accent, 'stack deployed', 'git · main@4f2c1e9')}
${card('f3', 1020, 214, 210, t.up, 'edge-01', 'tunnel · connected')}`;
  return svg(1280, 320, 'rdockr: Docker, Swarm and Kubernetes. One container.', css, body);
}

// Feature icons, 32x32 stroke paths.
const ICONS = {
  box: 'M4 10l12-6 12 6v12l-12 6-12-6zM4 10l12 6 12-6M16 16v12',
  git: 'M10 6v20M10 12a6 6 0 0 0 6 6h4M22 18a3 3 0 1 0 0 .1M10 6a3 3 0 1 0 0 .1M10 26a3 3 0 1 0 0 .1',
  edge: 'M4 16h6M22 16h6M10 10h12v12H10zM16 4v6M16 22v6',
  k8s: 'M16 3l11 5 3 12-8 9H10l-8-9 3-12zM16 11v10M11 16h10',
  lock: 'M8 14h16v13H8zM11 14V9a5 5 0 0 1 10 0v5M16 19v3',
  term: 'M4 6h24v20H4zM9 13l4 3-4 3M15 20h7',
};
const FEATURES = [
  ['box', 'Containers and stacks', 'Images, volumes, networks, compose'],
  ['git', 'GitOps', 'Deploy from git, redeploy by webhook'],
  ['edge', 'Edge agents', 'Remote hosts over a reverse tunnel'],
  ['k8s', 'Swarm and Kubernetes', 'Services, nodes, namespaces, apps'],
  ['lock', 'Access control', 'Teams, RBAC, LDAP and OAuth'],
  ['term', 'Console and logs', 'Shell, logs, stats, kubectl'],
];

function features(t) {
  const css = `
.c{animation:in .6s ease-out both}
@keyframes in{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:translateY(0)}}
.i{fill:none;stroke:${t.accent};stroke-width:2;stroke-linecap:round;stroke-linejoin:round;transform-box:fill-box;transform-origin:center;animation:pulse 6s ease-in-out infinite}
@keyframes pulse{0%,100%{transform:scale(1)}50%{transform:scale(1.08)}}
.card{fill:${t.panel};stroke:${t.line}}
.t{font:600 20px ${SANS};fill:${t.text}}
.d{font:400 15px ${SANS};fill:${t.muted}}`;
  const body = FEATURES.map(([icon, title, desc], n) => {
    const x = 10 + (n % 3) * 420, y = 10 + Math.floor(n / 3) * 120;
    return `<g class="c" style="animation-delay:${n * 0.15}s"><rect class="card" x="${x}" y="${y}" width="400" height="100" rx="10"/><rect x="${x + 24}" y="${y + 24}" width="52" height="52" rx="10" fill="${t.primary}" opacity=".25"/><g transform="translate(${x + 34} ${y + 34})"><path class="i" style="animation-delay:${n}s" d="${ICONS[icon]}"/></g><text class="t" x="${x + 96}" y="${y + 48}">${title}</text><text class="d" x="${x + 96}" y="${y + 74}">${desc}</text></g>`;
  }).join('');
  return svg(1280, 230, 'Features: containers and stacks, GitOps, Edge agents, Swarm and Kubernetes, access control, console and logs', css, body);
}

const STEPS = [
  ['1', 'Run one container', 'Docker socket + data volume'],
  ['2', 'Add environments', 'Local, TCP/TLS, Edge, Kubernetes'],
  ['3', 'Deploy', 'Compose stacks or git repos'],
  ['4', 'Operate', 'Logs, console, RBAC, audit log'],
];

function how(t) {
  const css = `
.s{animation:in .6s ease-out both}
@keyframes in{from{opacity:0;transform:translateY(12px)}to{opacity:1;transform:translateY(0)}}
.flow{fill:none;stroke:${t.accent};stroke-width:3;stroke-dasharray:10 14;animation:run 4s linear infinite}
@keyframes run{from{stroke-dashoffset:96}to{stroke-dashoffset:0}}
.base{fill:none;stroke:${t.line};stroke-width:3}
.card{fill:${t.panel};stroke:${t.line}}
.n{font:700 22px ${SANS};fill:#fff}
.t{font:600 19px ${SANS};fill:${t.text}}
.d{font:400 14px ${SANS};fill:${t.muted}}`;
  const body = `<path class="base" d="M160 70H1120"/><path class="flow" d="M160 70H1120"/>` + STEPS.map(([n, title, desc], i) => {
    const cx = 160 + i * 320;
    return `<g class="s" style="animation-delay:${i * 0.25}s"><circle cx="${cx}" cy="70" r="30" fill="${t.primary}" stroke="${t.accent}" stroke-width="2"/><text class="n" x="${cx}" y="78" text-anchor="middle">${n}</text><text class="t" x="${cx}" y="140" text-anchor="middle">${title}</text><text class="d" x="${cx}" y="166" text-anchor="middle">${desc}</text></g>`;
  }).join('');
  return svg(1280, 190, 'How it works: run one container, add environments, deploy, operate', css, body);
}

function divider(t) {
  const css = `.m{animation:slide 10s linear infinite}@keyframes slide{from{transform:translateX(-28px)}to{transform:translateX(0)}}`;
  const body = `<defs><pattern id="st" width="14" height="14" patternUnits="userSpaceOnUse" patternTransform="rotate(135)"><path d="M0 0v14" stroke="${t.accent}" stroke-width="2"/></pattern><linearGradient id="fade"><stop offset="0" stop-color="#fff" stop-opacity="0"/><stop offset=".5" stop-color="#fff"/><stop offset="1" stop-color="#fff" stop-opacity="0"/></linearGradient><mask id="mk"><rect width="1280" height="12" fill="url(#fade)"/></mask></defs><g mask="url(#mk)" opacity=".6"><rect class="m" width="1320" height="12" fill="url(#st)"/></g>`;
  return svg(1280, 12, '', css, body);
}

for (const [name, t] of Object.entries(THEMES)) {
  writeFileSync(`${out}banner-${name}.svg`, banner(t));
  writeFileSync(`${out}features-${name}.svg`, features(t));
  writeFileSync(`${out}how-it-works-${name}.svg`, how(t));
  writeFileSync(`${out}divider-${name}.svg`, divider(t));
}
