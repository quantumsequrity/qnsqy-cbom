// The page: takes files, hands them to the scan in worker.js, shows the result.
const at = (id) => document.getElementById(id);
const canvas = at('squares');
const field = at('field');
const tip = at('tip');
const what = at('what');

let worker;
let label = ''; // the name of what was chosen
let title = ''; // the same, and that it is an example
let choice = 0; // the number of the last choice of the visitor
let waiting = null; // a scan that was asked for before the scanner was there
let busy = null; // the scan that runs
let loading = true;
let ready = false;
let broken = false; // the scanner could not start
const map = { count: 0, closed: 0, folders: 0, findings: 0, lit: new Map(), cell: 12, columns: 1, each: 1, squares: 0, start: true };

// The files that belong to this version of the page, each with its address and
// its hash (mark.py). The browser refuses one of another version.
const PARTS = JSON.parse(at('parts').textContent);

// All that the page needs is loaded once. From then on a second policy refuses
// every further request, and the page works on when the network is gone. The
// examples: a title, and the file in the folder examples.
const EXAMPLES = {
  image: ['shop-image.tar', 'shop-image.tar'],
  nginx: ['nginx.conf', 'nginx.conf'],
  ssh: ['sshd_config', 'etc/ssh/sshd_config'],
};
const loaded = load();
async function load() {
  const get = async (name) => {
    const [address, integrity] = PARTS[name];
    const ask = async (cache) => {
      const answer = await fetch(address, { integrity, cache });
      if (!answer.ok) throw new Error(name);
      return answer;
    };
    // What came damaged can lie in the cache of the browser. The second time it
    // is asked for past that.
    return ask('default').catch(() => ask('reload'));
  };
  const compile = async (answer) => (answer.headers.get('content-type') === 'application/wasm'
    ? WebAssembly.compileStreaming(answer) : WebAssembly.compile(await answer.arrayBuffer()));
  const [made, ours, module, examples] = await Promise.all([
    get('pkg/qnsqy_cbom_web.js').then((answer) => answer.text()),
    get('worker.js').then((answer) => answer.text()),
    get('pkg/qnsqy_cbom_web_bg.wasm').then(compile),
    Promise.all(Object.entries(EXAMPLES).map(async ([name, [, path]]) => [name, await (await get(`examples/${path}`)).blob()])),
    document.fonts.load('20px "Departure Mono"').catch(() => {}),
  ]);
  const lock = document.createElement('meta');
  lock.httpEquiv = 'Content-Security-Policy';
  lock.content = "default-src 'none'; script-src 'wasm-unsafe-eval'; worker-src blob:; style-src 'unsafe-inline'";
  document.head.append(lock);
  loading = false;
  return {
    code: URL.createObjectURL(new Blob([made, '\n', ours], { type: 'text/javascript' })),
    module,
    examples: Object.fromEntries(examples),
  };
}

async function begin() {
  ready = false;
  worker = null;
  try {
    const { code, module } = await loaded;
    const one = new Worker(code);
    worker = one;
    one.onmessage = ({ data }) => { if (one === worker) heard(data); };
    one.onerror = () => { if (one === worker) (ready ? failed('') : unusable()); };
    one.postMessage({ module });
  } catch {
    unusable();
  }
}

// A new worker takes the place of one that runs or has stopped. What the old
// one held is gone.
function again() {
  busy = null;
  worker.terminate();
  begin();
}

function heard(data) {
  if (data.ready) {
    ready = true;
    at('version').textContent = data.ready;
    if (waiting) { say(`Reading ${label}`); send(waiting); waiting = null; }
    return;
  }
  if (data.unusable) return unusable();
  if (data.lit) for (const [number, path] of data.lit) map.lit.set(number, { path, state: 'keep', names: [] });
  if (data.read) {
    map.count = Math.max(map.count, data.read);
    say(`${several(map.count, 'file')} read`, true);
    drawSoon();
  }
  if (data.done) done(data.done);
  if (data.save) save(data.save);
  if (data.failed !== undefined) failed(data.failed, data.saving);
}

function number(value) { return value.toLocaleString('en-US'); }
function several(value, name) { return `${number(value)} ${name}${value === 1 ? '' : 's'}`; }
// A name can hold marks that turn the text behind them, or that nobody sees.
// They are written out, as the report does it.
function plain(name) {
  return name.replace(/[\p{Cc}\u00ad\u061c\u180e\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb\u{e0000}-\u{e007f}]/gu,
    (mark) => `\\u{${mark.codePointAt(0).toString(16)}}`);
}

// The line over the squares. What changes all the time is marked as busy: who
// has the page read aloud hears the end of it.
function say(text, goesOn = false) {
  what.setAttribute('aria-busy', goesOn);
  what.textContent = text;
}
function unusable() {
  broken = true;
  waiting = null;
  field.hidden = at('legend').hidden = true;
  say('The scanner could not start. Load this page again, or use the program for your computer, which does the same: npx qnsqy-cbom scan .');
}

// A page without a result: nothing of an old one is left in it. At the start, and
// when there is nothing to scan, the field asks for a file. While a scan runs it
// has squares and their legend.
function clear(text, start) {
  label = title = '';
  map.count = map.closed = map.folders = map.findings = 0;
  map.lit.clear();
  map.start = start;
  tip.hidden = at('result').hidden = at('part').hidden = true;
  tip.textContent = at('part').textContent = '';
  at('report').shadowRoot?.replaceChildren();
  field.classList.toggle('start', start);
  canvas.setAttribute('aria-hidden', start);
  at('drop').hidden = !start;
  at('legend').hidden = start || broken;
  what.classList.remove('late');
  say(text);
  draw();
}

// A new choice ends what came before it: a scan that runs or waits, what is
// shown, and what the scanner holds. The number says later whether it is still
// the last one.
function choose(text, start = false) {
  if (busy) again(); else worker?.postMessage({ forget: true });
  waiting = null;
  clear(text, start);
  return choice += 1;
}
at('clear').onclick = () => {
  again();
  choose('', true);
  at('files').focus({ preventScroll: true });
  scrollTo(0, 0);
};

// A scan: names and contents in the same order.
function scan(name, names, files, kind = '') {
  if (broken) { unusable(); return; }
  label = plain(name);
  title = kind + label;
  say(loading ? `Loading the scanner, 4 MB. Then it reads ${label}` : `Reading ${label}`);
  const task = { label: name, names, files };
  if (ready) send(task); else waiting = task;
}
function send(task) {
  busy = task;
  worker.postMessage({ scan: task });
}

// What a person wants to know first: how many files, and what has to change.
// `closed` are those of the files that could not be read. Something can have been
// found in one of them all the same, before the place where the reading ended.
// The folders that could not be opened are none of the files.
function sentence({ files, closed, folders, squares }) {
  const change = squares.filter((one) => one.change).length;
  const other = squares.length - change;
  const have = (count) => (files === 1 ? 'It has' : `${count === files ? 'All' : number(count)} of them ${count === 1 ? 'has' : 'have'}`);
  const read = `could not be read${squares.length > files - closed ? ' in full' : ''}.`;
  const all = several(files, 'file');
  const found = [];
  if (change) found.push(`${have(change)} cryptography that has to change${other ? `, ${number(other)} ${other === 1 ? 'has' : 'have'} other cryptography` : ''}.`);
  else if (other) found.push(`${have(other)} cryptography. Nothing was found that has to change.`);
  else if (closed < files) found.push('No cryptography was found.');
  if (folders) found.push(`${several(folders, 'folder')} could not be opened.`);
  const first = `${all}${!closed ? ' read.' : files === 1 ? `. It ${read}` : `, ${number(closed)} ${read}`}`;
  // A number stays beside its word, and a last word does not stand alone.
  const text = `${first}\n${found.join(' ')}`.replace(/(\d) /g, '$1\u00a0').replace(/ (\w+\.)/g, '\u00a0$1');
  return `${title === all ? '' : `${title}, `}${text}`;
}

function done(result) {
  busy = null;
  map.count = result.files;
  map.closed = result.closed;
  map.folders = result.folders;
  map.findings = result.findings;
  for (const { number: at, path, change, names } of result.squares) {
    map.lit.set(at, { path, state: change ? 'change' : 'keep', names });
  }
  draw();
  say(sentence(result));
  at('part').hidden = result.whole;
  at('part').textContent = result.ended
    ? 'The scan ended before the last file: the result is as large as it can be in a browser. The program for your computer reads on.'
    : 'Some places need a closer look. The report below lists them.';
  show(result.report);
  at('result').hidden = false;
}

// The report is the program's own page. It stands in a tree of its own, so
// that its style and that of this page do not touch each other. Here it begins
// with the findings: the numbers of all things stand beside their list.
function show(html) {
  const page = new DOMParser().parseFromString(html, 'text/html');
  const head = (words) => [...page.querySelectorAll('h2')].find((one) => one.textContent.startsWith(words));
  const [list, standing] = [head('Assets ('), head('Algorithms against')];
  if (list && standing) list.before(standing, standing.nextElementSibling);
  list?.after(page.querySelector('.tiles'));
  const host = at('report');
  const root = host.shadowRoot ?? host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = [...page.querySelectorAll('style')].map((s) => s.textContent).join('\n') + OURS;
  root.replaceChildren(style, ...page.querySelectorAll('main'));
}
const OURS = `
:host{display:block;color:var(--ink);font:16px/1.55 var(--text)}
main{max-width:none;padding:0}
main>h1,main>.sub{display:none}
h2{font:400 22px/1.2 var(--display);border:0;margin:36px 0 12px;padding:0}
.tiles{margin:0}
.tile{border-radius:0;border-width:0 0 0 3px;background:none}
.tile b{font:400 30px/1.1 var(--display)}
@media (max-width:640px){table,tbody,tr,td{display:block}tr:has(th){display:none}td,td.num{border:0;padding:2px 0;text-align:left;white-space:normal}tr{padding:12px 0;border-bottom:1px solid var(--line)}}
`;

// The result is gone with the scanner that held it. A scan that was asked for
// while the last result was saved goes on.
function failed(why, saving = false) {
  const next = saving && busy;
  again();
  if (next) { waiting = next; return; }
  const said = saving ? `The result of ${label} could not be saved` : `The scan of ${label || 'these files'} stopped`;
  clear(`${said}${why ? `: ${why}` : ''}. The program for your computer may do it: npx qnsqy-cbom scan .`, true);
}

// Saving
const NAMES = { cyclonedx: 'cbom.json', 'cyclonedx-1.6': 'cbom-1.6.json', html: 'report.html', spdx: 'cbom.spdx.json', 'spdx-3.0.1': 'cbom.spdx3.json', sarif: 'cbom.sarif', csv: 'cbom.csv', markdown: 'cbom.md' };
function save({ format, bytes }) { keep(new Blob([bytes]), NAMES[format]); }
function keep(blob, name) {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 10000);
}
// A picture of the result for others: the name that was chosen, the numbers
// and the squares, and no name of a file that was found.
async function picture() {
  const colours = { none: '#dedbd4', keep: '#0a0a0a', change: '#fa6400', empty: '#f4f2ee' };
  const sheet = document.createElement('canvas');
  [sheet.width, sheet.height] = [1200, 630];
  const pen = sheet.getContext('2d');
  await document.fonts.load('22px "Departure Mono"').catch(() => {}); // then with other letters
  if (at('result').hidden) return; // cleared in the meantime
  const write = (text, size, x, y) => {
    pen.font = `${size}px "Departure Mono", monospace`;
    pen.fillStyle = colours.keep;
    pen.fillText(text, x, y);
    return x + pen.measureText(text).width;
  };
  pen.fillStyle = '#fff';
  pen.fillRect(0, 0, 1200, 630);
  // 1,100 pixels hold 31 letters of this size.
  const letters = [...title];
  write(letters.length > 31 ? `${letters.slice(0, 18).join('')}...${letters.slice(-10).join('')}` : title, 55, 50, 88);
  const files = several(map.count, 'file');
  const holding = map.count === 1 && map.findings ? several(map.findings, 'finding') : `${number(map.lit.size)} with cryptography`;
  const nothing = map.closed ? `${number(map.closed)} could not be read`
    : map.folders ? `${several(map.folders, 'folder')} could not be opened` : 'no cryptography found';
  write(`${files}, ${map.lit.size ? holding : nothing}`, 33, 50, 142);
  const squares = plan(1100, () => 340);
  pen.save();
  pen.translate(50, 184);
  paint(pen, squares, Math.floor(340 / squares.cell), colours);
  pen.restore();
  let x = 50;
  for (const [colour, text] of [[colours.change, 'has to change'], [colours.keep, 'other cryptography']]) {
    pen.fillStyle = colour;
    pen.fillRect(x, 568, 16, 16);
    x = write(text, 22, x + 28, 584) + 28;
  }
  const from = 'quantumsequrity.github.io/qnsqy-cbom';
  write(from, 22, 1150 - pen.measureText(from).width, 584);
  sheet.toBlob((blob) => keep(blob, 'cryptography.png'));
}
at('picture').onclick = picture;
for (const button of document.querySelectorAll('[data-save]')) {
  button.onclick = () => worker.postMessage({ save: button.dataset.save });
}
at('format').onchange = (event) => {
  if (event.target.value) worker.postMessage({ save: event.target.value });
  event.target.value = '';
};

// Choosing
const NOTHING = 'There is no file in it.';
function chosen(list) {
  const files = [...list];
  choose(files.length ? '' : NOTHING, !files.length);
  if (!files.length) return;
  const names = files.map((file) => file.webkitRelativePath || file.name);
  const top = names[0].split('/')[0];
  const folder = names[0].includes('/') && names.every((name) => name.startsWith(`${top}/`));
  scan(folder ? top : files.length === 1 ? files[0].name : `${number(files.length)} files`,
    folder ? names.map((name) => name.slice(top.length + 1)) : names, files);
}
for (const id of ['files', 'folder']) at(id).onchange = (event) => { chosen(event.target.files); event.target.value = ''; };

// Dropping, anywhere on the page. A folder is read with what is in it, many
// parts at a time. In the place of a part that the browser may not open stands
// the reason, and the report says it: the name of a folder then ends with `/`.
// `goes` hears how many files there are, and says whether to go on.
async function inside(entry) {
  if (entry.isFile) return new Promise((good, bad) => entry.file(good, bad));
  const reader = entry.createReader();
  const all = [];
  for (;;) {
    const some = await new Promise((good, bad) => reader.readEntries(good, bad));
    if (!some.length) return all;
    all.push(...some);
  }
}
async function everything(dropped, goes) {
  const out = [];
  for (let open = dropped; open.length;) {
    const below = [];
    for (let at = 0; at < open.length; at += 200) {
      if (!goes(out.length)) return out;
      await Promise.all(open.slice(at, at + 200).map(async ([path, entry]) => {
        try {
          const found = await inside(entry);
          if (entry.isFile) out.push([path, found]);
          else for (const one of found) below.push([path ? `${path}/${one.name}` : one.name, one]);
        } catch (error) {
          out.push([entry.isFile ? path : `${path}/`, `the browser could not open it (${error.name})`]);
        }
      }));
    }
    open = below;
  }
  return out;
}
addEventListener('dragover', (event) => { event.preventDefault(); field.classList.add('over'); });
addEventListener('dragleave', (event) => { if (!event.relatedTarget) field.classList.remove('over'); });
addEventListener('drop', async (event) => {
  event.preventDefault();
  field.classList.remove('over');
  const entries = [...event.dataTransfer.items].map((item) => item.webkitGetAsEntry?.()).filter(Boolean);
  if (!entries.length) {
    // A text or a link that was dropped by mistake is no choice.
    if (event.dataTransfer.files.length) chosen(event.dataTransfer.files);
    return;
  }
  const mine = choose('Reading the list of files');
  const one = entries.length === 1 && entries[0];
  const out = await everything(entries.map((entry) => [one && one.isDirectory ? '' : entry.name, entry]), (count) => {
    if (count && mine === choice) say(`Reading the list of files: ${number(count)}`, true);
    return mine === choice;
  });
  if (mine !== choice) return;
  if (!out.some(([, file]) => file instanceof File)) return clear(out.length ? 'The browser could not open it. Choose the files instead.' : NOTHING, true);
  scan(one ? one.name : `${number(entries.length)} things`, out.map(([name]) => name), out.map(([, file]) => file));
});

// Examples
async function example(name) {
  const mine = choose(loading ? 'Loading the scanner, 4 MB' : '');
  const [file, path] = EXAMPLES[name];
  try {
    const { examples } = await loaded;
    if (mine === choice) scan(file, [path], [examples[name]], 'Example: ');
  } catch {
    unusable();
  }
}
at('examples').onclick = (event) => { if (event.target.dataset.example) example(event.target.dataset.example); };

// The squares: one for each file, in the order in which they are read. When
// there are more files than room, one stands for several. `most` says how high
// the field may be with squares of a size.
function plan(wide, most) {
  const count = Math.max(map.count, 1);
  let cell = 48;
  let each = 1;
  const columns = () => Math.max(1, Math.floor(wide / cell));
  const high = () => Math.ceil(count / each / columns()) * cell;
  while (cell > 8 && high() > most(cell)) cell -= 2;
  while (high() > most(0)) each += 1;
  return { cell, each, columns: columns(), squares: Math.ceil(map.count / each) };
}
// A square shows the most that one of its files says.
const STATES = ['empty', 'none', 'keep', 'change'];
function paint(pen, { cell, each, columns, squares }, rows, colours) {
  const size = cell - Math.max(2, Math.round(cell / 6));
  const shown = new Uint8Array(rows * columns).fill(1, 0, squares);
  for (const [at, { state }] of map.lit) {
    const index = Math.floor((at - 1) / each);
    shown[index] = Math.max(shown[index], STATES.indexOf(state));
  }
  shown.forEach((state, index) => {
    pen.fillStyle = colours[STATES[state]];
    pen.fillRect((index % columns) * cell, Math.floor(index / columns) * cell, size, size);
  });
}
// While a scan runs, news come faster than a slow device can draw.
let soon = false;
function drawSoon() {
  if (soon) return;
  soon = true;
  requestAnimationFrame(() => { soon = false; draw(); });
}
function draw() {
  const ratio = devicePixelRatio || 1;
  const wide = field.clientWidth;
  Object.assign(map, plan(wide, (cell) => (cell > 24 ? 100 : cell ? 320 : 420)));
  const rows = Math.max(Math.ceil(map.squares / map.columns), Math.round(120 / map.cell));
  canvas.width = wide * ratio;
  canvas.height = rows * map.cell * ratio;
  canvas.style.height = `${rows * map.cell}px`;
  const pen = canvas.getContext('2d');
  pen.scale(ratio, ratio);
  if (map.start) at('drop').style.right = `${wide - map.columns * map.cell + map.cell / 6}px`;
  const colour = getComputedStyle(document.documentElement);
  const [none, keep, change, empty] = ['--none', '--ink', '--change', '--empty'].map((name) => colour.getPropertyValue(name));
  paint(pen, map, rows, { none, keep, change, empty });
  // At the start the squares are a frame around the line that asks for a file.
  if (map.start) pen.clearRect(map.cell, map.cell, (map.columns - 2) * map.cell, (rows - 2) * map.cell);
}
new ResizeObserver(draw).observe(field);
matchMedia('(prefers-color-scheme: dark)').addEventListener('change', draw);

// What a square stands for, under a pointer or a finger. The report has the same
// as text.
canvas.onpointermove = canvas.onpointerdown = (event) => {
  const { left, top } = canvas.getBoundingClientRect();
  const column = Math.floor((event.clientX - left) / map.cell);
  // The room beside the last column belongs to no square.
  const index = column < map.columns ? Math.floor((event.clientY - top) / map.cell) * map.columns + column : -1;
  const here = [];
  for (let at = index * map.each + 1; at <= (index + 1) * map.each; at += 1) if (map.lit.has(at)) here.push(map.lit.get(at));
  tip.hidden = !here.length;
  if (!here.length) return;
  tip.replaceChildren(...here.slice(0, 4).map(({ path, names }) => {
    const line = document.createElement('span');
    const place = document.createElement('b');
    place.textContent = plain(path);
    line.append(place, names.length ? ` ${plain(names.slice(0, 5).join(', '))}${names.length > 5 ? ` and ${names.length - 5} more` : ''}` : '');
    return line;
  }));
  const wide = field.clientWidth;
  tip.style.left = `${Math.min(event.clientX - left, wide - Math.min(420, wide))}px`;
  tip.style.top = `${event.clientY - top + 22}px`;
};
// A finger leaves when it is lifted: then the text stays until the next touch.
canvas.onpointerleave = (event) => { if (event.pointerType === 'mouse') tip.hidden = true; };
addEventListener('pointerdown', (event) => { if (event.target !== canvas) tip.hidden = true; });

clear('', true);
begin();
