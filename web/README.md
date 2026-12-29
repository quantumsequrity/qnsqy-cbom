# qnsqy-cbom in a browser

The page in `site` scans the files that a visitor chooses, on the visitor's own computer. It is the same code as the program, compiled to WebAssembly.

* **No file leaves the device.** The page loads its own files once. Then it adds a [policy](site/page.js) that tells the browser to refuse further requests, even to the server that it came from. To see it for yourself, load the page, switch the network off, and scan as often as you like.
* **A file is read a piece at a time.** A container image of several gigabytes does not have to fit into memory.
* **What it cannot do:** read a whole server, a running system or a device, and follow a git repository. In a folder, no browser tells the page of links, and Safari does not tell it of hidden files either. A folder that is dropped on the page tells more than one that is chosen with the button: Chrome and Firefox then say which parts of it may not be opened, and the page names them. For the rest there is [the program](../README.md#install).

## Make it

```
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version 0.2.131 --locked
web/build.sh
python3 -m http.server --directory web/site
```

The build writes `site/index.html` from [index.html](index.html). The address of each file changes with its content, and its hash stands beside it, so that a browser never mixes the files of two versions.

## The letters

The title is set in [Departure Mono](https://departuremono.com) by Helena Zhang, under the [SIL Open Font License 1.1](site/fonts/OFL.txt).
