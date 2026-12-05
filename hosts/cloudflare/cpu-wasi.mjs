// Runs a wasm32-wasip1 program in Node's WASI, that is in V8, the engine of
// Workers: `node hosts/cloudflare/cpu-wasi.mjs <program.wasm>` (examples/cpu.rs).
import { readFile } from "node:fs/promises";
import { argv } from "node:process";
import { WASI } from "node:wasi";

const wasi = new WASI({ version: "preview1", args: [argv[2]], env: {}, returnOnExit: true });
const module = await WebAssembly.compile(await readFile(argv[2]));
const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
process.exitCode = wasi.start(instance);
