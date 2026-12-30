// try.mjs: open the page in Chrome as a visitor does, and look whether it waits
// for a file, whether it scans, whether nothing can be sent, whether it works
// when the network is gone, and what it says when a part of it is missing.
// Needs Node.js 22 and Google Chrome or Chromium.
//
// Usage: node web/try.mjs [folder of the page]
import { createServer } from 'node:http';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, extname, normalize } from 'node:path';

const site = process.argv[2] ?? join(import.meta.dirname, 'site');
const kinds = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.svg': 'image/svg+xml', '.woff2': 'font/woff2' };
const later = (time) => new Promise((good) => setTimeout(good, time));
const wrong = [];
const check = (name, right, said) => {
  console.log(`${right ? 'good' : 'WRONG'}: ${name}${right ? '' : ` (${said})`}`);
  if (!right) wrong.push(name);
};

// The page on an address of this computer. The files that `lacks` names are
// missing there, those that `slow` names take a second, and those that `other`
// names are of another version of the page. Those that `once` names are so at
// the first request, and the browser may keep them. The kind of those that
// `strange` names is not said.
async function serve({ lacks, slow, other, once, strange }) {
  const missing = [];
  const asked = []; // the addresses, each with the hash of what is behind it
  const server = createServer(async (ask, answer) => {
    let path = normalize(decodeURIComponent(new URL(ask.url, 'http://x').pathname));
    if (path === '/') path = '/index.html';
    if (slow?.test(path)) await later(1000);
    try {
      if (lacks?.test(path)) throw new Error('left out');
      const content = await readFile(join(site, path));
      const first = !asked.some(([address]) => address === ask.url);
      asked.push([ask.url, createHash('sha256').update(content).digest('hex')]);
      const wrong = other?.test(path) || (first && once?.test(path));
      const head = { 'content-type': (!strange?.test(path) && kinds[extname(path)]) || 'application/octet-stream' };
      if (once) head['cache-control'] = 'max-age=600';
      answer.writeHead(200, head).end(wrong ? Buffer.concat([content, Buffer.from('\n')]) : content);
    } catch {
      missing.push(path);
      answer.writeHead(404).end();
    }
  });
  await new Promise((ready) => server.listen(0, '127.0.0.1', ready));
  const end = () => { server.close(); server.closeAllConnections(); };
  return { address: `http://127.0.0.1:${server.address().port}/`, missing, asked, end };
}

const place = await mkdtemp(join(tmpdir(), 'page-'));
const chrome = spawn(process.env.CHROME ?? 'google-chrome', ['--headless=new', '--no-first-run', '--remote-debugging-port=0', `--user-data-dir=${join(place, 'profile')}`, 'about:blank'], { stdio: ['ignore', 'ignore', 'pipe'] });
const open = [];
try {
  const port = await new Promise((good, bad) => {
    let heard = '';
    chrome.stderr.on('data', (more) => {
      heard += more;
      const found = heard.match(/ws:\/\/127\.0\.0\.1:(\d+)\//);
      if (found) good(found[1]);
    });
    chrome.on('exit', () => bad(new Error(`Chrome did not start: ${heard}`)));
  });

  async function visit(how = {}) {
    const server = await serve(how);
    open.push(server);
    const tab = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json();
    const line = new WebSocket(tab.webSocketDebuggerUrl);
    await new Promise((ready) => { line.onopen = ready; });
    const answers = [];
    let scanner; // the worker that was made last
    line.onmessage = ({ data }) => {
      const { id, result, method, params } = JSON.parse(data);
      if (id) answers[id](result);
      if (method === 'Target.attachedToTarget') scanner = params.sessionId;
    };
    const call = (method, params, sessionId) => new Promise((good) => {
      const id = answers.push(good, good) - 1;
      line.send(JSON.stringify({ id, method, params, sessionId }));
    });
    // Run lines in the page, or in the worker.
    const run = async (expression, sessionId) => (await call('Runtime.evaluate', { expression, awaitPromise: true }, sessionId))?.result ?? {};
    const ask = async (expression) => (await run(expression)).value;
    const askScanner = async (expression) => (await run(expression, scanner)).value;
    // Wait until the page says what is wanted about the scan.
    const says = async (name, wanted) => {
      let now = '';
      for (const end = Date.now() + 20000; Date.now() < end && !wanted.test(now); await later(100)) {
        now = ((await ask('document.getElementById("what")?.textContent')) ?? '').replaceAll('\u00a0', ' ');
      }
      check(name, wanted.test(now), now);
    };
    // Choose files that `lines` make in the page.
    const choose = (lines) => ask(`(async () => {
      const choose = (files) => {
        const list = new DataTransfer();
        for (const file of files) list.items.add(file);
        const field = document.getElementById('files');
        field.files = list.files;
        field.dispatchEvent(new Event('change'));
      };
      ${lines}
    })()`);
    // Choose a folder of this computer, and drop one on the page.
    const pick = async (path) => call('DOM.setFileInputFiles', { files: [path], objectId: (await run('document.getElementById("folder")')).objectId });
    const width = (wide, high = 900) => call('Emulation.setDeviceMetricsOverride', { width: wide, height: high, deviceScaleFactor: 1, mobile: false });
    const drop = async (path, items = []) => {
      const data = { items, files: path ? [path] : [], dragOperationsMask: 1 };
      for (const type of ['dragEnter', 'dragOver', 'drop']) await call('Input.dispatchDragEvent', { type, x: 300, y: 300, data });
    };
    await call('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
    await call('Page.navigate', { url: server.address });
    return { ...server, ask, askScanner, says, choose, pick, drop, width };
  }

  // A page without a result: no square stands for a file, nothing can be saved,
  // no number is shown, and one line asks for a file.
  const fresh = (page) => page.ask(`(() => {
    const seen = (one) => one.checkVisibility();
    const squares = document.getElementById('squares');
    const { data } = squares.getContext('2d').getImageData(0, 0, squares.width, squares.height);
    const colours = new Set();
    for (let at = 0; at < data.length; at += 4) if (data[at + 3]) colours.add(data.slice(at, at + 3).join('.'));
    const there = [...document.querySelectorAll('.save, .legend, .part, #report')].filter(seen).map((one) => one.className || one.id);
    if (colours.size > 1) there.push(colours.size - 1 + ' colours of files');
    const text = document.getElementById('what').textContent;
    if (text) there.push(text);
    const asks = [...document.querySelectorAll('.field')].filter(seen).map((one) => one.innerText.trim()).join();
    return there.concat(asks).join(' | ');
  })()`);
  // What the page still holds of a result that is not shown any more.
  const rest = (page) => page.ask(`['tip', 'part'].map((id) => document.getElementById(id).textContent)
    .concat(document.getElementById('report').shadowRoot?.textContent ?? '').filter(Boolean).join(' | ')`);
  const held = async (page) => {
    let now;
    for (const end = Date.now() + 5000; Date.now() < end && now !== 'null'; await later(50)) now = await page.askScanner('String(found)');
    return now;
  };
  const loaded = async (page) => {
    for (const end = Date.now() + 20000; Date.now() < end; await later(50)) {
      if (await page.ask('document.getElementById("version")?.textContent')) return;
    }
  };
  // The number of findings, as the report says it.
  const findings = (page) => page.ask(`document.getElementById('report').shadowRoot.textContent.match(/Findings \\((\\d+)\\)/)?.[1]`);

  const page = await visit();
  await loaded(page);
  await later(500);
  const start = await fresh(page);
  check('a fresh page has no result, and asks for a file', start === 'Drop a file here', start);
  for (const [name, wide, high, last] of [['a screen', 1920, 975, '.more'], ['a phone', 390, 844, '.field']]) {
    await page.width(wide, high);
    await later(200);
    const ends = await page.ask(`document.querySelector('${last}').getBoundingClientRect().bottom`);
    check(`and what matters stands in the first view of ${name}`, ends <= high, `${ends} of ${high}`);
  }
  // The page is no narrow column in the middle of a screen: it takes about 1,600
  // of 1,920 pixels, and its parts end where it ends.
  const across = async (name, parts) => {
    await page.width(1920);
    await later(200);
    const [wide, ...left] = await page.ask(`(() => {
      const [all, ...parts] = [document.querySelector('main'), ${parts}].map((one) => one.getBoundingClientRect());
      return [all.width, ...parts.map(({ right }) => all.right - right)].map(Math.round);
    })().join()`).then((said) => said.split(',').map(Number));
    check(name, wide >= 1580 && wide <= 1660 && left.length > 1 && left.every((room) => Math.abs(room) <= 1), `${wide}, and beside its parts ${left}`);
    await page.width(1200);
  };
  await across('and it uses the width of a screen', "...document.querySelectorAll('.star, #title, .field, .more, .helped')");
  await page.width(1200);

  await page.ask('document.querySelector("[data-example=image]").click()');
  await page.says('the example is scanned, and called one', /^Example: shop-image\.tar, 9 files read\.\n3 of them have cryptography that has to change\.$/);
  check('no file is missing', !page.missing.length, page.missing.join(', '));

  // The address of a file changes with its content. So a browser that kept the
  // files of an older page does not use them for this one.
  const plainly = page.asked.filter(([address, hash]) => !/^\/$|\.(svg|woff2)$/.test(address) && address.split('?')[1] !== hash.slice(0, 12));
  check('each file is asked for by an address that changes with it', page.asked.length > 8 && !plainly.length, plainly.map(([address]) => address).join(', '));
  const first = await page.ask(`(() => {
    const report = [...document.getElementById('report').shadowRoot.querySelectorAll('h2')].map((one) => one.textContent.replace(/ \\(.*/, ''));
    return document.getElementById('what').compareDocumentPosition(document.getElementById('squares')) + ' ' + report[0] + ' ' + report.slice(-2, -1);
  })()`);
  check('the sentence stands over the squares, and the findings before the list of all things', first === '4 Findings Assets', first);
  await across('a result uses the width, too', "...document.querySelectorAll('.field, #clear'), ...document.getElementById('report').shadowRoot.querySelectorAll('table, .tiles')");

  const over = await page.ask(`(() => {
    const [squares, tip] = ['squares', 'tip'].map((id) => document.getElementById(id));
    const { left, right, top } = squares.getBoundingClientRect();
    for (let clientX = left + 3; clientX < right && !tip.textContent; clientX += 8) {
      squares.dispatchEvent(new PointerEvent('pointermove', { clientX, clientY: top + 3, pointerType: 'mouse' }));
    }
    return tip.textContent;
  })()`);
  await page.ask('document.getElementById("clear").click()');
  const cleared = await fresh(page);
  check('the result can be cleared away', cleared === 'Drop a file here', cleared);
  const remains = await rest(page);
  check('and nothing of it is left in the page', over && remains === '', `${over} -> ${remains}`);
  const kept = await held(page);
  check('nor in the scanner', kept === 'null', kept);
  await page.ask('document.querySelector("[data-example=image]").click()');
  await page.says('a scan after that works', /^Example: shop-image\.tar, 9 files read\./);

  // The picture for others: it is made, and it has its size.
  const picture = (page) => Promise.race([later(5000).then(() => 'none was made'), page.ask(`new Promise((good) => {
    HTMLAnchorElement.prototype.click = () => {};
    const make = URL.createObjectURL;
    URL.createObjectURL = (blob) => {
      createImageBitmap(blob).then(({ width, height }) => good(blob.type + ' ' + width + 'x' + height), () => good('no picture'));
      return make.call(URL, blob);
    };
    const button = document.getElementById('picture');
    if (button) button.click(); else good('no button for a picture');
  })`)]);
  const made = await picture(page);
  check('a picture of the result can be saved', made === 'image/png 1200x630', made);

  // Once the page is loaded nothing can be sent, neither to another place nor
  // to its own server, and not by the scanner either.
  for (const [name, to] of [['another place', 'https://example.com/'], ['its own server', page.address]]) {
    const send = `fetch("${to}", { mode: "no-cors" }).then(() => "sent", () => "refused")`;
    for (const [who, sent] of [['the page', await page.ask(send)], ['the scanner', await page.askScanner(send)]]) {
      check(`${who} cannot reach ${name}`, sent === 'refused', sent);
    }
  }

  // Without the network: a long scan, and two new choices that end it.
  page.end();
  await page.choose(`
    const many = Array.from({ length: 3000 }, (_, at) => new File(['ssl_protocols TLSv1.2;'], at + '.conf'));
    choose(many);
    await new Promise((later) => setTimeout(later, 100));
    choose(many);
    choose([new File(['Ciphers 3des-cbc'], 'sshd_config')]);`);
  await page.says('it works without the network, and a new choice ends a scan', /^sshd_config, 1 file read\.\nIt has cryptography that has to change\.$/);

  // Small files are read many at a time. Each of these holds another key.
  await page.choose(`
    const key = () => btoa('\\0\\0\\0\\x0bssh-ed25519\\0\\0\\0 ' + String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))));
    const before = (at) => '# a line\\n'.repeat(at % 9 ? at % 50 : 7200 + at / 9);
    choose(Array.from({ length: 1500 }, (_, at) => new File([before(at), 'ssh-ed25519 ', key(), ' a\\n'], at + '.pub')));`);
  await page.says('each of many files is read at its place', /^1,500 files read\.\nAll of them have cryptography that has to change\.$/);
  const each = await findings(page);
  check('and each of them has a finding', each === '1500', each);

  // Folders, dropped and chosen. One without a file takes the last result away.
  const [folder, empty] = [join(place, 'server'), join(place, 'empty')];
  await mkdir(join(folder, 'etc', 'ssh'), { recursive: true });
  await mkdir(empty);
  await writeFile(join(folder, 'etc', 'ssh', 'sshd_config'), 'Ciphers 3des-cbc\n');
  await writeFile(join(folder, 'nginx.conf'), 'ssl_protocols TLSv1;\n');
  for (const [how, give] of [['dropped', page.drop], ['chosen', page.pick]]) {
    await give(folder);
    await page.says(`a folder that is ${how} is scanned`, /^server, 2 files read\.\nAll of them have cryptography that has to change\.$/);
    await give(empty);
    await page.says(`it says that a folder that is ${how} is empty`, /no file/);
    const shown = await fresh(page);
    check(`and shows no old result when it was ${how}`, shown === 'There is no file in it. | Drop a file here', shown);
    const still = await held(page);
    check('and the scanner does not hold the old one', still === 'null', still);
  }

  const single = join(place, 'etc');
  await mkdir(join(single, 'ssh'), { recursive: true });
  await writeFile(join(single, 'ssh', 'sshd_config'), 'Ciphers 3des-cbc\n');
  for (const [how, give] of [['dropped', page.drop], ['chosen', page.pick]]) {
    await give(single);
    await page.says(`a folder with one file that is ${how} has its own name`, /^etc, 1 file read\.\nIt has cryptography/);
  }

  // What may not be opened in a dropped folder is said, and the rest is read.
  // (The user root may open everything.)
  if (process.getuid?.() > 0) {
    const [inside, file] = [join(folder, 'etc', 'private'), join(folder, 'etc', 'ssh', 'key')];
    await mkdir(inside);
    await writeFile(file, 'Ciphers 3des-cbc\n');
    for (const closed of [inside, file]) await chmod(closed, 0);
    await page.drop(folder);
    await page.says('a folder with closed parts is scanned', /^server, 3 files, 1 could not be read\.\n2 of them have cryptography that has to change\. 1 folder could not be opened\.$/);
    const said = await page.ask(`!document.getElementById('part').hidden
      && ['etc/private', 'etc/ssh/key'].every((name) => document.getElementById('report').shadowRoot.textContent.includes(name))`);
    check('and the closed parts are said', said === true, said);
    const broken = [];
    for (let wide = 320; wide <= 430; wide += 5) {
      await page.width(wide);
      broken.push(await page.ask(`(() => {
        const text = document.getElementById('what').firstChild;
        const part = document.createRange();
        return [...text.data.matchAll(/[^\\s\u00a0]+|\\d+\u00a0[a-z]+/g)].filter(({ 0: word, index }) => {
          part.setStart(text, index);
          part.setEnd(text, index + word.length);
          return new Set([...part.getClientRects()].map(({ top }) => top)).size > 1;
        }).map(([word]) => word).join(', ');
      })()`));
    }
    await page.width(1200);
    check('and no word of that is broken on a phone', broken.every((words) => words === ''), broken.join(' | '));
    await page.drop(file);
    await page.says('a closed file is not called free of cryptography', /^key, 1 file\. It could not be read\.\n$/);
    // Folders are no files: what is said of the files stays true beside them.
    const partly = join(place, 'partly');
    const shut = ['private', 'secret'].map((name) => join(partly, name));
    for (const one of shut) {
      await mkdir(one, { recursive: true });
      await chmod(one, 0);
    }
    for (const [name, content, said] of [
      ['nginx.conf', 'ssl_protocols TLSv1;\n', /^partly, 1 file read\.\nIt has cryptography that has to change\. 2 folders could not be opened\.$/],
      ['nginx.conf', 'worker_processes 1;\n', /^partly, 1 file read\.\nNo cryptography was found\. 2 folders could not be opened\.$/],
      ['notes.txt', 'a text\n', /^partly, 2 files read\.\nNo cryptography was found\. 2 folders could not be opened\.$/],
    ]) {
      await writeFile(join(partly, name), content);
      await page.drop(partly);
      await page.says(`closed folders are not taken for files (${name})`, said);
    }
    const words = await page.ask(`new Promise((good) => {
      const words = [];
      const pen = CanvasRenderingContext2D.prototype;
      const write = pen.fillText;
      pen.fillText = function (text, ...where) { words.push(text); return write.call(this, text, ...where); };
      const make = URL.createObjectURL;
      HTMLAnchorElement.prototype.click = () => {};
      URL.createObjectURL = (blob) => { pen.fillText = write; URL.createObjectURL = make; good(words.join(' | ')); return make.call(URL, blob); };
      document.getElementById('picture').click();
    })`);
    check('and a picture of it does not say that nothing was found', /^partly \| 2 files, 2 folders could not be opened \|/.test(words), words);
    for (const one of [inside, ...shut]) await chmod(one, 0o700);
  }

  // A text that is dropped by mistake changes nothing.
  const what = 'document.getElementById("what").textContent + document.getElementById("result").hidden';
  const before = await page.ask(what);
  await page.drop('', [{ mimeType: 'text/plain', data: 'a text' }]);
  await later(300);
  const after = await page.ask(what);
  check('a text that is dropped changes nothing', after === before && after.endsWith('false'), after);

  // A name with marks that turn the text behind them cannot deceive.
  await page.choose(`choose([new File(['Ciphers 3des-cbc'], 'sshd_config\\u202egnp.exe')]);`);
  await page.says('marks in a name that turn text are written out', /^sshd_config\\u\{202e\}gnp\.exe, 1 file read/);

  // The place of a file in an image is one long word. It is broken, so that the
  // text beside it has room and nothing stands outside the page.
  const long = `${'0123456789abcdef'.repeat(9)}.conf`;
  await page.choose(`choose([new File(['ssl_protocols TLSv1;'], '${long}')]);`);
  await page.says('a file with a long name is scanned', /^[0-9a-f]+\.conf, 1 file read/);
  for (const wide of [1200, 700, 390]) {
    await page.width(wide);
    const [text, all, over] = await page.ask(`(() => {
      const table = document.getElementById('report').shadowRoot.querySelector('.sev').closest('table');
      const cells = [...table.querySelectorAll('tr:last-child td')].map((cell) => cell.clientWidth);
      return [cells.at(-1), table.parentElement.clientWidth, document.documentElement.scrollWidth - innerWidth].join();
    })()`).then((said) => said.split(',').map(Number));
    check(`it does not take the room of the text, ${wide} pixels`, text > all * 0.45 && over <= 0, `${text} of ${all}, ${over} outside`);
  }
  await page.width(1200);

  // Of one thing in many files the report lists a part of the places. The
  // squares of the others say all the same that it has to change.
  await page.choose(`choose(Array.from({ length: 1200 }, (_, at) => new File(['import hashlib\\nhashlib.md5(b"x")\\n'], at + '.py')));`);
  await page.says('many files with the same thing are scanned', /^1,200 files read\.\nAll of them have cryptography that has to change\.$/);
  const black = await page.ask(`(() => {
    const squares = document.getElementById('squares');
    const { data } = squares.getContext('2d').getImageData(0, 0, squares.width, squares.height);
    let black = 0;
    for (let at = 0; at < data.length; at += 4) if (data[at] === 10 && data[at + 3] === 255) black += 1;
    return black;
  })()`);
  check('and each of them has to change', black === 0, `${black} black pixels`);

  // A result that is full ends the scan, and the page says that files are left.
  await page.choose(`
    const key = (at) => btoa('\\0\\0\\0\\x0bssh-ed25519\\0\\0\\0 ' + String(at).padStart(32, '0'));
    const keys = Array.from({ length: 20001 }, (_, at) => 'ssh-ed25519 ' + key(at)).join('\\n');
    choose([new File([keys], 'authorized_keys'), new File(['Ciphers 3des-cbc'], 'sshd_config')]);`);
  await page.says('a result that is full ends the scan', /^2 files, 1 file read\.\nIt has cryptography/);
  const full = await page.ask('document.getElementById("part").checkVisibility() && document.getElementById("part").textContent');
  check('and the page says that files are left', /ended before the last file/.test(full), full);

  // Each file has its square and its text, up to the edge of the field, and its
  // square in the picture.
  await page.choose(`choose(Array.from({ length: 200 }, (_, at) => new File(['ssl_protocols TLSv1;'], at + '.conf')));`);
  await page.says('two hundred files are scanned', /^200 files read\.\nAll of them have cryptography/);
  const told = await page.ask(`(() => {
    const squares = document.getElementById('squares');
    const { left, right, top, bottom } = squares.getBoundingClientRect();
    const over = (clientX, clientY) => {
      squares.dispatchEvent(new PointerEvent('pointermove', { clientX, clientY, pointerType: 'mouse' }));
      return document.querySelector('#tip:not([hidden]) b')?.textContent;
    };
    const names = new Set();
    for (let y = top + 1; y < bottom; y += 2) for (let x = left + 1; x < right; x += 2) names.add(over(x, y));
    return [...names].join(' ');
  })()`);
  const names = Array.from({ length: 200 }, (_, at) => `${at}.conf`).sort().join(' ');
  check('each square has the text of its file', told.trim() === names, told);
  const pictured = await page.ask(`new Promise((good) => {
    let drawn = 0;
    const pen = CanvasRenderingContext2D.prototype;
    const fill = pen.fillRect;
    pen.fillRect = function (...where) { drawn += this.fillStyle === '#fa6400'; return fill.call(this, ...where); };
    const make = URL.createObjectURL;
    HTMLAnchorElement.prototype.click = () => {};
    URL.createObjectURL = (blob) => { pen.fillRect = fill; URL.createObjectURL = make; good(drawn); return make.call(URL, blob); };
    document.getElementById('picture').click();
  })`);
  check('and the picture has all of them', pictured === 201, `${pictured}, with the one that says what the colour is`);

  // When the scanner stops while a result is saved, the result is gone, too.
  await page.askScanner('found = { write() { throw new Error("no room"); }, free() {} }; 0');
  await page.ask('document.querySelector("[data-save=cyclonedx]").click()');
  await page.says('it says that a result could not be saved', /could not be saved: no room/);
  const left = await fresh(page);
  check('and shows no result that nobody can save', left.endsWith('npx qnsqy-cbom scan . | Drop a file here'), left);
  await page.choose(`choose([new File(['Ciphers 3des-cbc'], 'sshd_config')]);`);
  await page.says('a scan after that works', /^sshd_config, 1 file read/);
  await page.askScanner('found = { write() { throw new Error("no room"); }, free() {} }; 0');
  await page.choose(`
    document.querySelector('[data-save=cyclonedx]').click();
    choose([new File(['ssl_protocols TLSv1;'], 'nginx.conf')]);`);
  await page.says('a choice that is made while a result is saved is scanned', /^nginx\.conf, 1 file read/);

  // The sentence for every kind of result. Its numbers stand in the name of the
  // file: the files, those that could not be read, the closed folders, and the
  // files with cryptography that has to change or need not.
  await page.askScanner(`wasm_bindgen.scan = (name) => {
    const [files, closed, folders, change, other] = name.split('-').map(Number);
    const squares = Array.from({ length: change + other }, (_, at) => ({ number: at + 1, path: 'a', change: at < change, names: [] }));
    return { files, closed, folders, findings: change, whole: true, ended: false, squares: () => JSON.stringify(squares), write: () => new Uint8Array(), free() {} };
  }; 0`);
  for (const [numbers, said] of [
    ['1-0-0-1-0', '1 file read.\nIt has cryptography that has to change.'],
    ['1-0-0-0-1', '1 file read.\nIt has cryptography. Nothing was found that has to change.'],
    ['1-0-0-0-0', '1 file read.\nNo cryptography was found.'],
    ['1-0-1-0-0', '1 file read.\nNo cryptography was found. 1 folder could not be opened.'],
    ['1-1-0-0-0', '1 file. It could not be read.\n'],
    ['1-1-2-0-0', '1 file. It could not be read.\n2 folders could not be opened.'],
    ['1-1-0-1-0', '1 file. It could not be read in full.\nIt has cryptography that has to change.'],
    ['3-0-2-3-0', '3 files read.\nAll of them have cryptography that has to change. 2 folders could not be opened.'],
    ['4-0-0-1-2', '4 files read.\n1 of them has cryptography that has to change, 2 have other cryptography.'],
    ['3-2-0-1-0', '3 files, 2 could not be read.\n1 of them has cryptography that has to change.'],
    ['3-2-0-2-0', '3 files, 2 could not be read in full.\n2 of them have cryptography that has to change.'],
    ['3-3-0-0-0', '3 files, 3 could not be read.\n'],
    ['1234-1000-1000-0-0', '1,234 files, 1,000 could not be read.\nNo cryptography was found. 1,000 folders could not be opened.'],
  ]) {
    await page.choose(`choose([new File([''], '${numbers}')]);`);
    await page.says(`the sentence for ${numbers}`, new RegExp(`^${numbers}, ${said.replaceAll('.', '\\.')}$`));
  }

  // A window without any width does not stop the page.
  const narrow = page.ask(`(async () => {
    const field = document.getElementById('field');
    for (const wide of ['0px', '5px', '']) {
      field.style.width = wide;
      await new Promise((later) => setTimeout(later, 100));
    }
    return 'drawn';
  })()`);
  const drawn = await Promise.race([narrow, later(5000).then(() => 'it hangs')]);
  check('a window without width does not stop it', drawn === 'drawn', drawn);

  // While the page loads, the last choice counts.
  const early = await visit({ slow: /\.wasm$/ });
  await early.ask('new Promise((good) => { if (document.readyState === "complete") good(); else addEventListener("load", good); })');
  await early.choose(`
    document.querySelector('[data-example=nginx]').click();
    choose([new File(['Ciphers 3des-cbc'], 'sshd_config')]);`);
  await early.says('while the page loads, the last choice counts', /^sshd_config, 1 file read/);

  // The letters are only an ornament.
  const plain = await visit({ lacks: /\.woff2$/ });
  await loaded(plain);
  await plain.ask('document.querySelector("[data-example=image]").click()');
  await plain.says('it works without its letters', /^Example: shop-image\.tar, 9 files read/);
  const simple = await picture(plain);
  check('and a picture can be saved without them', simple === 'image/png 1200x630', simple);

  // A file of another version is not used, whatever its address says.
  for (const [file, looks, wanted] of [
    ['page.js', `getComputedStyle(document.getElementById('what')).visibility + ' ' + document.getElementById('what').textContent`, /^visible If this line stays, the page could not start\./],
    ['worker.js', `document.getElementById('what').textContent`, /^The scanner could not start\./],
    ['qnsqy_cbom_web_bg.wasm', `document.getElementById('what').textContent`, /^The scanner could not start\./],
    ['style.css', `document.getElementById('version').textContent && document.styleSheets.length + ' styles'`, /^0 styles$/],
  ]) {
    const mixed = await visit({ other: new RegExp(`/${file}$`) });
    let now;
    for (const end = Date.now() + 8000; Date.now() < end && !wanted.test(now); await later(100)) now = await mixed.ask(looks);
    check(`${file} of another version is not used`, wanted.test(now), now);
  }

  // A file that came damaged is asked for once more, past what the browser kept.
  const again = await visit({ once: /\/(worker|qnsqy_cbom_web)\.js$|\.wasm$|\.tar$/ });
  await loaded(again);
  await again.ask('document.querySelector("[data-example=image]").click()');
  await again.says('a file that came damaged is asked for again', /^Example: shop-image\.tar, 9 files read/);
  // The scanner is 4 MB. It is loaded once, also where its kind is not said.
  const strange = await visit({ strange: /\.wasm$/ });
  await loaded(strange);
  const times = strange.asked.filter(([address]) => /\.wasm/.test(address)).length;
  check('the scanner is loaded once', times === 1, `${times} times`);

  // When the scanner cannot be loaded, the page says so, also after a choice.
  const without = await visit({ lacks: /\.wasm$/ });
  await without.says('it says that the scanner could not start', /could not start/);
  await without.choose(`choose([new File(['Ciphers 3des-cbc'], 'sshd_config')]);`);
  await later(300);
  await without.says('it says so again after a choice', /could not start/);
  await without.ask(`{
    const legend = document.getElementById('legend');
    new MutationObserver(() => { if (!legend.hidden) legend.dataset.seen = 'seen'; }).observe(legend, { attributeFilter: ['hidden'] });
  }`);
  await without.drop(single);
  await later(300);
  await without.says('and after a folder is dropped', /could not start/);
  const lone = await without.ask('document.getElementById("legend").dataset.seen ?? "never"');
  check('the legend of the squares is not shown without them', lone === 'never', lone);
} finally {
  chrome.kill();
  for (const server of open) server.end();
  await new Promise((gone) => { chrome.exitCode === null ? chrome.on('exit', gone) : gone(); });
  await rm(place, { recursive: true, force: true, maxRetries: 5 });
}
process.exit(wrong.length ? 1 : 0);
