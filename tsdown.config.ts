import { defineConfig } from 'tsdown'

export default defineConfig({
  // The root API, and the protocol layer as its own subpath. Both import
  // NtlmError, so tsdown puts it in one shared chunk and instanceof works from
  // either entry.
  entry: ['src/index.ts', 'src/protocol.ts'],
  format: ['esm'],
  // Emit index.js and index.d.ts rather than tsdown's .mjs/.d.mts: the package
  // is "type": "module", and package.json's exports point at .js and .d.ts.
  fixedExtension: false,
  dts: true,
  sourcemap: false,
  clean: true,
})
