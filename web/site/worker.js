// The scan runs here, beside the page, so that the page can be used meanwhile.
// page.js makes a worker of pkg/qnsqy_cbom_web.js and this file together, and
// its first message brings the compiled scanner. Nothing is loaded from here.

let found = null;
let lit = [];
let told = 0;

// The scan calls these two while it runs.
self.filesRead = (count) => {
  const now = performance.now();
  if (now - told < 40) return;
  told = now;
  self.postMessage({ read: count, lit: lit.splice(0) });
};
self.fileHolds = (number, path) => { lit.push([number, path]); };

async function begin(module) {
  try {
    await wasm_bindgen({ module_or_path: module });
    self.postMessage({ ready: wasm_bindgen.version() });
  } catch {
    self.postMessage({ unusable: true });
  }
}

self.onmessage = ({ data }) => {
  if (data.module) { begin(data.module); return; }
  try {
    if (data.forget || data.scan) { found?.free(); found = null; }
    if (data.scan) {
      const { label, names, files } = data.scan;
      lit = [];
      found = wasm_bindgen.scan(label, names, files, Math.floor(Date.now() / 1000));
      self.postMessage({
        done: {
          files: found.files, closed: found.closed, folders: found.folders, findings: found.findings, whole: found.whole, ended: found.ended,
          squares: JSON.parse(found.squares()), report: text(found.write('html')),
        },
        lit: lit.splice(0),
      });
    } else if (data.save && found) {
      const bytes = found.write(data.save);
      self.postMessage({ save: { format: data.save, bytes } }, [bytes.buffer]);
    }
  } catch (error) {
    // A stop inside the scanner has no text that would help a visitor.
    self.postMessage({ failed: error instanceof WebAssembly.RuntimeError ? '' : String(error?.message ?? error), saving: 'save' in data });
  }
};

function text(bytes) { return new TextDecoder().decode(bytes); }
