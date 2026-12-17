<p align="center">
  <img src="https://flatbuffers.dev/assets/flatbuffers_logo.svg" alt="FlatBuffers Logo" width="200"/>
</p>

<h1 align="center">flatc-wasm</h1>

<p align="center">
  <a href="https://digitalarsenal.github.io/flatbuffers/">https://digitalarsenal.github.io/flatbuffers/</a>
</p>

<p align="center">
  <strong>FlatBuffers compiler as WebAssembly — run <code>flatc</code> in Node.js or the browser with zero native dependencies</strong>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/flatc-wasm"><img src="https://img.shields.io/npm/v/flatc-wasm.svg" alt="npm"></a>
  <a href="https://github.com/DigitalArsenal/flatbuffers/actions/workflows/build.yml"><img src="https://github.com/DigitalArsenal/flatbuffers/actions/workflows/build.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/DigitalArsenal/flatbuffers/actions/workflows/docs.yml"><img src="https://github.com/DigitalArsenal/flatbuffers/actions/workflows/docs.yml/badge.svg" alt="Docs"></a>
  <a href="https://github.com/DigitalArsenal/flatbuffers/actions/workflows/npm-publish-wasm.yml"><img src="https://github.com/DigitalArsenal/flatbuffers/actions/workflows/npm-publish-wasm.yml/badge.svg" alt="Publish"></a>
  <a href="https://github.com/DigitalArsenal/flatbuffers/blob/master/LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-blue.svg" alt="License"></a>
</p>

---

## Features

| Category | Features |
|----------|----------|
| **Schema** | Add, remove, list, and export FlatBuffer schemas |
| **Conversion** | JSON ↔ FlatBuffer binary with auto-detection |
| **Code Gen** | 13 languages: C++, TypeScript, Go, Rust, Python, Java, C#, Swift, Kotlin, Dart, PHP, Lua, Nim |
| **JSON Schema** | Import JSON Schema as input, export FlatBuffers to JSON Schema |
| **Encryption** | Per-field AES-256-CTR encryption with `(encrypted)` attribute |
| **Streaming** | Process large data with streaming APIs |
| **Cross-Lang** | Same WASM runs in Node.js, Go, Python, Rust, Java, C#, Swift |
| **Runtimes** | Embedded language runtimes for 11 languages, retrievable as JSON or ZIP |
| **Zero Deps** | Self-contained with inlined WASM binaries |
| **WASI** | `dist/flatc-wasi.wasm`: JSON ↔ binary converter for WasmEdge, wasmtime and `node:wasi`, no JS glue ([WASI.md](WASI.md)) |

---

## Installation

```bash
npm install flatc-wasm
```

---

## Requirements

| Platform | Minimum Version |
|----------|-----------------|
| Node.js | 18.0.0 or higher |
| Chrome | 57+ |
| Firefox | 52+ |
| Safari | 11+ |
| Edge | 79+ |

**Dependencies:**
- No native dependencies required (self-contained WASM)
- Optional: `hd-wallet-wasm` (included) for HD key derivation

**For building from source:**
- Emscripten SDK (emsdk)
- CMake 3.16+
- Python 3.8+

---

## Table of Contents

- [Quick Start](#quick-start)
- [FlatcRunner API](#flatcrunner-api) (Recommended)
- [Low-Level API Reference](#low-level-api-reference)
  - [Module Initialization](#module-initialization)
  - [Schema Management](#schema-management)
  - [JSON/Binary Conversion](#jsonbinary-conversion)
  - [Code Generation](#code-generation)
  - [Streaming API](#streaming-api)
  - [Low-Level C API](#low-level-c-api)
- [Browser Usage](#browser-usage)
- [Streaming Server](#streaming-server)
- [Examples](#examples)
- [Building from Source](#building-from-source)
- [TypeScript Support](#typescript-support)
- [Aligned Binary Format](#aligned-binary-format)
  - [Why Use Aligned Format?](#why-use-aligned-format)
  - [Basic Usage](#basic-usage)
  - [Fixed-Length Strings](#fixed-length-strings)
  - [Supported Types](#supported-types)
  - [WASM Interop Example](#wasm-interop-example)
- [Encryption](#encryption)
  - [Per-Field Encryption](#per-field-encryption)
  - [FlatcRunner Encryption API](#flatcrunner-encryption-api)
  - [Streaming Encryption](#streaming-encryption)
  - [Encryption Configuration](#encryption-configuration)
  - [FIPS Mode](#fips-mode)
- [Embedded Language Runtimes](#embedded-language-runtimes)
  - [Overview](#overview)
  - [Retrieving Runtimes](#retrieving-runtimes)
  - [Low-Level Runtime API](#low-level-runtime-api)
  - [Embedded Runtime Languages](#embedded-runtime-languages)
  - [Build-Time Generation](#build-time-generation)
- [Plugin Architecture](#plugin-architecture)
  - [Code Generator Plugins](#code-generator-plugins)
  - [Schema Transformation Plugins](#schema-transformation-plugins)
  - [Custom Language Generator Example](#custom-language-generator-example)
- [License](#license)

---

## Quick Start

The recommended way to use flatc-wasm is through the `FlatcRunner` class, which provides a clean CLI-style interface:

```javascript
import { FlatcRunner } from 'flatc-wasm';

// Initialize the runner
const flatc = await FlatcRunner.init();

// Check version
console.log(flatc.version());  // "flatc version 25.x.x"

// Define schema as a virtual file tree
const schemaInput = {
  entry: '/schemas/monster.fbs',
  files: {
    '/schemas/monster.fbs': `
      namespace Game;
      table Monster {
        name: string;
        hp: short = 100;
      }
      root_type Monster;
    `
  }
};

// Convert JSON to binary
const binary = flatc.generateBinary(schemaInput, '{"name": "Orc", "hp": 150}');
console.log('Binary size:', binary.length, 'bytes');

// Convert binary back to JSON
const json = flatc.generateJSON(schemaInput, {
  path: '/data/monster.bin',
  data: binary
});
console.log('JSON:', json);

// Generate TypeScript code
const code = flatc.generateCode(schemaInput, 'ts');
console.log('Generated files:', Object.keys(code));
```

### Alternative: Low-Level Module API

For advanced use cases, you can also use the raw WASM module directly:

```javascript
import createFlatcWasm from 'flatc-wasm';

const flatc = await createFlatcWasm();
console.log('FlatBuffers version:', flatc.getVersion());

// Add schema using Embind API
const handle = flatc.createSchema('monster.fbs', schema);
console.log('Schema ID:', handle.id());
```

---

## FlatcRunner API

The `FlatcRunner` class provides a high-level, type-safe API for all flatc operations. It wraps the flatc CLI with a virtual filesystem, making it easy to use in Node.js and browser environments.

### Initialization

```javascript
import { FlatcRunner } from 'flatc-wasm';

// Basic initialization
const flatc = await FlatcRunner.init();

// With custom options
const flatc = await FlatcRunner.init({
  print: (text) => console.log('[flatc]', text),
  printErr: (text) => console.error('[flatc]', text),
});

// Check version
console.log(flatc.version());  // "flatc version 25.x.x"

// Get full help text
console.log(flatc.help());
```

### Schema Input Format

All operations use a schema input tree that represents virtual files:

```javascript
// Simple single-file schema
const simpleSchema = {
  entry: '/schema.fbs',
  files: {
    '/schema.fbs': `
      table Message { text: string; }
      root_type Message;
    `
  }
};

// Multi-file schema with includes
const multiFileSchema = {
  entry: '/schemas/game.fbs',
  files: {
    '/schemas/game.fbs': `
      include "common.fbs";
      namespace Game;
      table Player {
        id: uint64;
        position: Common.Vec3;
        name: string;
      }
      root_type Player;
    `,
    '/schemas/common.fbs': `
      namespace Common;
      struct Vec3 {
        x: float;
        y: float;
        z: float;
      }
    `
  }
};
```

### Binary Generation (JSON → FlatBuffer)

Convert JSON data to FlatBuffer binary format:

```javascript
const binary = flatc.generateBinary(schemaInput, jsonData, {
  unknownJson: true,   // Allow unknown fields in JSON (default: true)
  strictJson: false,   // Require strict JSON conformance (default: false)
  sizePrefix: true,    // Size-prefixed FlatBuffer, as flatc --size-prefixed (default: true)
});

// Example with actual data
const schema = {
  entry: '/player.fbs',
  files: {
    '/player.fbs': `
      table Player { name: string; score: int; }
      root_type Player;
    `
  }
};

const json = JSON.stringify({ name: 'Alice', score: 100 });
const binary = flatc.generateBinary(schema, json);
console.log('Binary size:', binary.length, 'bytes');  // ~32 bytes
```

### JSON Generation (FlatBuffer → JSON)

Convert FlatBuffer binary back to JSON:

```javascript
const json = flatc.generateJSON(schemaInput, {
  path: '/data/input.bin',  // Virtual path (filename used for output naming)
  data: binaryData          // Uint8Array containing FlatBuffer binary
}, {
  strictJson: true,    // Output strict JSON format (default: true)
  rawBinary: true,     // Allow binaries without file_identifier (default: true)
  defaultsJson: false, // Include fields with default values (default: false)
  encoding: 'utf8',    // Return as string; use null for Uint8Array
});

// Round-trip example
const originalJson = '{"name": "Bob", "score": 250}';
const binary = flatc.generateBinary(schema, originalJson);
const recoveredJson = flatc.generateJSON(schema, {
  path: '/player.bin',
  data: binary
});
console.log(JSON.parse(recoveredJson));  // { name: 'Bob', score: 250 }
```

### Code Generation

Generate source code for any supported language:

```javascript
const files = flatc.generateCode(schemaInput, language, options);
```

#### Supported Languages

| Language    | Flag         | File Extension  |
| ----------- | ------------ | --------------- |
| C++         | `cpp`        | `.h`            |
| C#          | `csharp`     | `.cs`           |
| Dart        | `dart`       | `.dart`         |
| Go          | `go`         | `.go`           |
| Java        | `java`       | `.java`         |
| Kotlin      | `kotlin`     | `.kt`           |
| Kotlin KMP  | `kotlin-kmp` | `.kt`           |
| Lobster     | `lobster`    | `.lobster`      |
| Lua         | `lua`        | `.lua`          |
| Nim         | `nim`        | `.nim`          |
| PHP         | `php`        | `.php`          |
| Python      | `python`     | `.py`           |
| Rust        | `rust`       | `.rs`           |
| Swift       | `swift`      | `.swift`        |
| TypeScript  | `ts`         | `.ts`           |
| JSON        | `json`       | `.json`         |
| JSON Schema | `jsonschema` | `.schema.json`  |

#### Code Generation Options

```javascript
const files = flatc.generateCode(schemaInput, 'cpp', {
  // General options
  genObjectApi: true,    // Generate object-based API (Pack/UnPack methods)
  genOnefile: true,      // Generate all output in a single file
  genMutable: true,      // Generate mutable accessors for tables
  genCompare: true,      // Generate comparison operators
  genNameStrings: true,  // Generate type name strings for enums
  reflectNames: true,    // Add minimal reflection with field names
  reflectTypes: true,    // Add full reflection with type info
  genJsonEmit: true,     // Generate JSON emit helpers
  noIncludes: true,      // Don't generate include statements
  keepPrefix: true,      // Keep original prefix/namespace structure
  noWarnings: true,      // Suppress warning messages
  genAll: true,          // Generate code for all schemas (not just root)

  // Language-specific options
  pythonTyping: true,    // Python: Generate type hints (PEP 484)
  tsFlexBuffers: true,   // TypeScript: Include FlexBuffers support
  tsNoImportExt: true,   // TypeScript: Don't add .js to imports
  goModule: 'mymodule',  // Go: Module path for generated code
  goPackagePrefix: 'pkg' // Go: Package prefix for imports
});

// Result is a map of filename → content
for (const [filename, content] of Object.entries(files)) {
  console.log(`Generated: ${filename} (${content.length} bytes)`);
  // Write to disk, upload, etc.
}
```

#### Code Generation Examples

```javascript
// Generate TypeScript with object API
const tsFiles = flatc.generateCode(schema, 'ts', { genObjectApi: true });

// Generate Python with type hints
const pyFiles = flatc.generateCode(schema, 'python', { pythonTyping: true });

// Generate Rust
const rsFiles = flatc.generateCode(schema, 'rust');

// Generate C++ with all features
const cppFiles = flatc.generateCode(schema, 'cpp', {
  genObjectApi: true,
  genMutable: true,
  genCompare: true,
});
```

### JSON Schema Support

#### Export FlatBuffer Schema to JSON Schema

```javascript
const jsonSchema = flatc.generateJsonSchema(schemaInput);
const parsed = JSON.parse(jsonSchema);
console.log(parsed.$schema);  // "http://json-schema.org/draft-04/schema#"
```

#### Import JSON Schema

You can use JSON Schema files as input to FlatcRunner:

```javascript
const jsonSchemaInput = {
  entry: '/person.schema.json',
  files: {
    '/person.schema.json': JSON.stringify({
      "$schema": "http://json-schema.org/draft-07/schema#",
      "type": "object",
      "properties": {
        "name": { "type": "string" },
        "age": { "type": "integer" }
      },
      "required": ["name"]
    })
  }
};

// Generate code from JSON Schema
const code = flatc.generateCode(jsonSchemaInput, 'typescript');
```

### Virtual Filesystem Operations

The FlatcRunner provides direct access to the Emscripten virtual filesystem:

```javascript
// Mount a single file
flatc.mountFile('/schemas/types.fbs', schemaContent);

// Mount multiple files at once
flatc.mountFiles([
  { path: '/schemas/a.fbs', data: 'table A { x: int; }' },
  { path: '/schemas/b.fbs', data: 'table B { y: int; }' },
  { path: '/data/input.json', data: new Uint8Array([...]) },
]);

// Read a file back
const content = flatc.readFile('/schemas/a.fbs', { encoding: 'utf8' });

// Read as binary
const binary = flatc.readFile('/data/output.bin');  // Returns Uint8Array

// List directory contents
const files = flatc.readdir('/schemas');  // ['a.fbs', 'b.fbs']

// Recursively list all files
const allFiles = flatc.listAllFiles('/schemas');

// Delete files
flatc.unlink('/data/input.json');
flatc.rmdir('/data');
```

### Low-Level CLI Access

For advanced use cases, you can run any flatc command directly:

```javascript
// Run arbitrary flatc commands
const result = flatc.runCommand(['--help']);
console.log(result.code);    // Exit code (0 = success)
console.log(result.stdout);  // Standard output
console.log(result.stderr);  // Standard error

// Example: Generate binary schema (.bfbs)
flatc.mountFile('/schema.fbs', schemaContent);
const result = flatc.runCommand([
  '--binary',
  '--schema',
  '-o', '/output',
  '/schema.fbs'
]);

if (result.code === 0) {
  const bfbs = flatc.readFile('/output/schema.bfbs');
}

// Example: Use specific flatc flags
flatc.runCommand([
  '--cpp',
  '--gen-object-api',
  '--gen-mutable',
  '--scoped-enums',
  '-o', '/output',
  '/schema.fbs'
]);
```

### Error Handling

All FlatcRunner methods throw errors with descriptive messages:

```javascript
try {
  const binary = flatc.generateBinary(schema, '{ invalid json }');
} catch (error) {
  console.error('Conversion failed:', error.message);
  // "flatc binary generation failed (exit 0):
  //  error: ... json parse error ..."
}

try {
  const code = flatc.generateCode(schema, 'invalid-language');
} catch (error) {
  console.error('Code generation failed:', error.message);
}

// Check command results manually
const result = flatc.runCommand(['--invalid-flag']);
if (result.code !== 0 || result.stderr.includes('error:')) {
  console.error('Command failed:', result.stderr);
}
```

### Complete Example: Build Pipeline

```javascript
import { FlatcRunner } from 'flatc-wasm';
import { writeFileSync } from 'fs';

async function buildSchemas() {
  const flatc = await FlatcRunner.init();

  // Define your schemas
  const schema = {
    entry: '/schemas/game.fbs',
    files: {
      '/schemas/game.fbs': `
        namespace Game;

        enum ItemType : byte { Weapon, Armor, Potion }

        table Item {
          id: uint32;
          name: string (required);
          type: ItemType;
          value: int = 0;
        }

        table Inventory {
          items: [Item];
          gold: int;
        }

        root_type Inventory;
      `
    }
  };

  // Generate code for multiple languages
  const languages = ['typescript', 'python', 'rust', 'go'];

  for (const lang of languages) {
    const files = flatc.generateCode(schema, lang, {
      genObjectApi: true,
    });

    for (const [filename, content] of Object.entries(files)) {
      const outPath = `./generated/${lang}/${filename}`;
      writeFileSync(outPath, content);
      console.log(`Generated: ${outPath}`);
    }
  }

  // Generate JSON Schema for documentation
  const jsonSchema = flatc.generateJsonSchema(schema);
  writeFileSync('./docs/inventory.schema.json', jsonSchema);

  // Test conversion
  const testData = {
    items: [
      { id: 1, name: 'Sword', type: 'Weapon', value: 100 },
      { id: 2, name: 'Shield', type: 'Armor', value: 50 },
    ],
    gold: 500
  };

  const binary = flatc.generateBinary(schema, JSON.stringify(testData));
  console.log(`Binary size: ${binary.length} bytes`);

  const recovered = flatc.generateJSON(schema, {
    path: '/inventory.bin',
    data: binary
  });
  console.log('Round-trip successful:', JSON.parse(recovered));
}

buildSchemas().catch(console.error);
```

---

## Low-Level API Reference

### Module Initialization

#### ESM (recommended)

```javascript
import createFlatcWasm from 'flatc-wasm';

const flatc = await createFlatcWasm();
```

#### CommonJS

```javascript
const createFlatcWasm = require('flatc-wasm');

const flatc = await createFlatcWasm();
```

#### Embind High-Level API

The module provides a high-level API via Emscripten's Embind:

```javascript
const flatc = await createFlatcWasm();

// Version
flatc.getVersion();        // Returns "25.x.x"
flatc.getLastError();      // Returns last error message

// Schema management (returns SchemaHandle objects)
const handle = flatc.createSchema(name, source);
handle.id();               // Schema ID (number)
handle.name();             // Schema name (string)
handle.valid();            // Is handle valid? (boolean)
handle.release();          // Remove schema and invalidate handle

// Get all schemas
const handles = flatc.getAllSchemas();  // Returns array of SchemaHandle
```

---

### Schema Management

#### Adding Schemas

```javascript
// From string (.fbs format)
const handle = flatc.createSchema('monster.fbs', `
  namespace Game;
  table Monster {
    name: string;
    hp: int = 100;
  }
  root_type Monster;
`);

// Check if valid
if (handle.valid()) {
  console.log('Schema added with ID:', handle.id());
}
```

#### Adding JSON Schema

JSON Schema files are automatically detected and converted:

```javascript
// JSON Schema is auto-detected by content or .schema.json extension
const handle = flatc.createSchema('person.schema.json', `{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "type": "object",
  "properties": {
    "name": { "type": "string" },
    "age": { "type": "integer" }
  },
  "required": ["name"]
}`);
```

#### Listing and Removing Schemas

```javascript
// List all schemas
const schemas = flatc.getAllSchemas();
for (const schema of schemas) {
  console.log(`ID: ${schema.id()}, Name: ${schema.name()}`);
}

// Remove a schema
handle.release();
console.log('Valid after release:', handle.valid());  // false
```

---

### JSON/Binary Conversion

For conversions, use the low-level C API which provides direct memory access:

#### Helper Functions

```javascript
const encoder = new TextEncoder();
const decoder = new TextDecoder();

// Write string to WASM memory
function writeString(str) {
  const bytes = encoder.encode(str);
  const ptr = flatc._malloc(bytes.length);
  flatc.HEAPU8.set(bytes, ptr);
  return [ptr, bytes.length];
}

// Write bytes to WASM memory
function writeBytes(data) {
  const ptr = flatc._malloc(data.length);
  flatc.HEAPU8.set(data, ptr);
  return ptr;
}

// Get error message
function getLastError() {
  const ptr = flatc._wasm_get_last_error();
  return ptr ? flatc.UTF8ToString(ptr) : 'Unknown error';
}
```

#### JSON to Binary

```javascript
const schemaId = handle.id();
const json = '{"name": "Goblin", "hp": 50}';

const [jsonPtr, jsonLen] = writeString(json);
const outLenPtr = flatc._malloc(4);

try {
  const resultPtr = flatc._wasm_json_to_binary(schemaId, jsonPtr, jsonLen, outLenPtr);

  if (resultPtr === 0) {
    throw new Error(getLastError());
  }

  const len = flatc.getValue(outLenPtr, 'i32');
  const binary = flatc.HEAPU8.slice(resultPtr, resultPtr + len);

  console.log('Binary size:', binary.length, 'bytes');
  // binary is a Uint8Array containing the FlatBuffer
} finally {
  flatc._free(jsonPtr);
  flatc._free(outLenPtr);
}
```

#### Binary to JSON

```javascript
const binPtr = writeBytes(binary);
const outLenPtr = flatc._malloc(4);

try {
  const resultPtr = flatc._wasm_binary_to_json(schemaId, binPtr, binary.length, outLenPtr);

  if (resultPtr === 0) {
    throw new Error(getLastError());
  }

  const len = flatc.getValue(outLenPtr, 'i32');
  const jsonBytes = flatc.HEAPU8.slice(resultPtr, resultPtr + len);
  const json = decoder.decode(jsonBytes);

  console.log('JSON:', json);
} finally {
  flatc._free(binPtr);
  flatc._free(outLenPtr);
}
```

#### Auto-Detect Format

```javascript
// Detect format without conversion
const dataPtr = writeBytes(data);
const format = flatc._wasm_detect_format(dataPtr, data.length);
flatc._free(dataPtr);

// format: 0 = JSON, 1 = Binary, -1 = Unknown
console.log('Format:', format === 0 ? 'JSON' : format === 1 ? 'Binary' : 'Unknown');
```

#### Auto-Convert

```javascript
const dataPtr = writeBytes(data);
const outPtrPtr = flatc._malloc(4);
const outLenPtr = flatc._malloc(4);

try {
  // Returns: 0 = input was JSON (output is binary)
  //          1 = input was binary (output is JSON)
  //         -1 = error
  const format = flatc._wasm_convert_auto(schemaId, dataPtr, data.length, outPtrPtr, outLenPtr);

  if (format < 0) {
    throw new Error(getLastError());
  }

  const outPtr = flatc.getValue(outPtrPtr, 'i32');
  const outLen = flatc.getValue(outLenPtr, 'i32');
  const result = flatc.HEAPU8.slice(outPtr, outPtr + outLen);

  if (format === 0) {
    console.log('Converted JSON to binary:', result.length, 'bytes');
  } else {
    console.log('Converted binary to JSON:', decoder.decode(result));
  }
} finally {
  flatc._free(dataPtr);
  flatc._free(outPtrPtr);
  flatc._free(outLenPtr);
}
```

---

### Code Generation

Generate code for any supported language:

```javascript
// Language IDs
const Language = {
  CPP: 0,
  CSharp: 1,
  Dart: 2,
  Go: 3,
  Java: 4,
  Kotlin: 5,
  Python: 6,
  Rust: 7,
  Swift: 8,
  TypeScript: 9,
  PHP: 10,
  JSONSchema: 11,
  FBS: 12,  // Re-export as .fbs
};

// Generate TypeScript code
const outLenPtr = flatc._malloc(4);

try {
  const resultPtr = flatc._wasm_generate_code(schemaId, Language.TypeScript, outLenPtr);

  if (resultPtr === 0) {
    throw new Error(getLastError());
  }

  const len = flatc.getValue(outLenPtr, 'i32');
  const codeBytes = flatc.HEAPU8.slice(resultPtr, resultPtr + len);
  const code = decoder.decode(codeBytes);

  console.log(code);
} finally {
  flatc._free(outLenPtr);
}
```

#### Get Language ID by Name

```javascript
// Get language ID from name (case-insensitive)
const [namePtr, nameLen] = writeString('typescript');
const langId = flatc._wasm_get_language_id(namePtr);
flatc._free(namePtr);

console.log('TypeScript ID:', langId);  // 9

// Aliases supported: "ts", "typescript", "c++", "cpp", "c#", "csharp", etc.
```

#### List Supported Languages

```javascript
const languages = flatc._wasm_get_supported_languages();
console.log(flatc.UTF8ToString(languages));
// "cpp,csharp,dart,go,java,kotlin,python,rust,swift,typescript,php,jsonschema,fbs"
```

---

### Streaming API

For processing large data without multiple JavaScript/WASM boundary crossings:

#### Stream Buffer Operations

```javascript
// Reset stream buffer
flatc._wasm_stream_reset();

// Add data in chunks
const chunk1 = encoder.encode('{"name":');
const chunk2 = encoder.encode('"Dragon", "hp": 500}');

// Write chunk 1
let ptr = flatc._wasm_stream_prepare(chunk1.length);
flatc.HEAPU8.set(chunk1, ptr);
flatc._wasm_stream_commit(chunk1.length);

// Write chunk 2
ptr = flatc._wasm_stream_prepare(chunk2.length);
flatc.HEAPU8.set(chunk2, ptr);
flatc._wasm_stream_commit(chunk2.length);

// Check accumulated size
console.log('Stream size:', flatc._wasm_stream_size());  // 31

// Convert accumulated data
const outPtrPtr = flatc._malloc(4);
const outLenPtr = flatc._malloc(4);

const format = flatc._wasm_stream_convert(schemaId, outPtrPtr, outLenPtr);

if (format >= 0) {
  const outPtr = flatc.getValue(outPtrPtr, 'i32');
  const outLen = flatc.getValue(outLenPtr, 'i32');
  const result = flatc.HEAPU8.slice(outPtr, outPtr + outLen);
  console.log('Converted:', result.length, 'bytes');
}

flatc._free(outPtrPtr);
flatc._free(outLenPtr);
```

#### Add Schema via Streaming

```javascript
// Stream a large schema file
flatc._wasm_stream_reset();

for (const chunk of schemaChunks) {
  const ptr = flatc._wasm_stream_prepare(chunk.length);
  flatc.HEAPU8.set(chunk, ptr);
  flatc._wasm_stream_commit(chunk.length);
}

const [namePtr, nameLen] = writeString('large_schema.fbs');
const schemaId = flatc._wasm_stream_add_schema(namePtr, nameLen);
flatc._free(namePtr);

if (schemaId < 0) {
  console.error('Failed:', getLastError());
}
```

---

### Low-Level C API

Complete list of exported C functions:

#### Utility Functions

| Function | Description |
|----------|-------------|
| `_wasm_get_version()` | Get FlatBuffers version string |
| `_wasm_get_last_error()` | Get last error message |
| `_wasm_clear_error()` | Clear error state |

#### Memory Management

| Function | Description |
|----------|-------------|
| `_wasm_malloc(size)` | Allocate memory |
| `_wasm_free(ptr)` | Free memory |
| `_wasm_realloc(ptr, size)` | Reallocate memory |
| `_malloc(size)` | Standard malloc |
| `_free(ptr)` | Standard free |

#### Schema Management

| Function | Description |
|----------|-------------|
| `_wasm_schema_add(name, nameLen, src, srcLen)` | Add schema, returns ID or -1 |
| `_wasm_schema_remove(id)` | Remove schema by ID |
| `_wasm_schema_count()` | Get number of loaded schemas |
| `_wasm_schema_list(outIds, maxCount)` | List schema IDs |
| `_wasm_schema_get_name(id)` | Get schema name by ID |
| `_wasm_schema_export(id, format, outLen)` | Export schema (0=FBS, 1=JSON Schema) |

#### Conversion Functions

| Function | Description |
|----------|-------------|
| `_wasm_json_to_binary(schemaId, json, jsonLen, outLen)` | JSON to FlatBuffer |
| `_wasm_binary_to_json(schemaId, bin, binLen, outLen)` | FlatBuffer to JSON |
| `_wasm_convert_auto(schemaId, data, dataLen, outPtr, outLen)` | Auto-detect and convert |
| `_wasm_detect_format(data, dataLen)` | Detect format (0=JSON, 1=Binary, -1=Unknown) |

#### Output Buffer Management

| Function | Description |
|----------|-------------|
| `_wasm_get_output_ptr()` | Get output buffer pointer |
| `_wasm_get_output_size()` | Get output buffer size |
| `_wasm_reserve_output(capacity)` | Pre-allocate output buffer |
| `_wasm_clear_output()` | Clear output buffer |

#### Stream Buffer Management

| Function | Description |
|----------|-------------|
| `_wasm_stream_reset()` | Clear stream buffer |
| `_wasm_stream_prepare(bytes)` | Prepare buffer for writing, returns pointer |
| `_wasm_stream_commit(bytes)` | Confirm bytes written |
| `_wasm_stream_size()` | Get current stream size |
| `_wasm_stream_data()` | Get stream buffer pointer |
| `_wasm_stream_convert(schemaId, outPtr, outLen)` | Convert stream buffer |
| `_wasm_stream_add_schema(name, nameLen)` | Add schema from stream buffer |

#### Code Generation

| Function | Description |
|----------|-------------|
| `_wasm_generate_code(schemaId, langId, outLen)` | Generate code |
| `_wasm_get_supported_languages()` | Get comma-separated language list |
| `_wasm_get_language_id(name)` | Get language ID from name |

---

## Browser Usage

### ES Module

```html
<script type="module">
import createFlatcWasm from 'https://unpkg.com/flatc-wasm/dist/flatc-wasm.js';

async function main() {
  const flatc = await createFlatcWasm();
  console.log('Version:', flatc.getVersion());

  // Add schema
  const handle = flatc.createSchema('person.fbs', `
    table Person {
      name: string;
      age: int;
    }
    root_type Person;
  `);

  // Convert JSON to binary
  const encoder = new TextEncoder();
  const json = '{"name": "Alice", "age": 30}';
  const jsonBytes = encoder.encode(json);

  const jsonPtr = flatc._malloc(jsonBytes.length);
  flatc.HEAPU8.set(jsonBytes, jsonPtr);
  const outLenPtr = flatc._malloc(4);

  const resultPtr = flatc._wasm_json_to_binary(
    handle.id(), jsonPtr, jsonBytes.length, outLenPtr
  );

  if (resultPtr) {
    const len = flatc.getValue(outLenPtr, 'i32');
    const binary = flatc.HEAPU8.slice(resultPtr, resultPtr + len);
    console.log('Binary size:', binary.length);

    // Download as file
    const blob = new Blob([binary], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'person.bin';
    a.click();
  }

  flatc._free(jsonPtr);
  flatc._free(outLenPtr);
}

main();
</script>
```

### With Bundlers (Webpack, Vite, etc.)

```javascript
// Works out of the box with modern bundlers
import createFlatcWasm from 'flatc-wasm';

const flatc = await createFlatcWasm();
```

---

## Streaming Server

For high-throughput scenarios, use the streaming CLI server:

### Start Server

```bash
# TCP server
npx flatc-wasm --tcp 9876

# Unix socket
npx flatc-wasm --socket /tmp/flatc.sock

# stdin/stdout daemon
npx flatc-wasm --daemon
```

### JSON-RPC Protocol

Send JSON-RPC 2.0 requests (one per line):

```bash
# Get version
echo '{"jsonrpc":"2.0","id":1,"method":"version"}' | nc localhost 9876

# Add schema
echo '{"jsonrpc":"2.0","id":2,"method":"addSchema","params":{"name":"monster.fbs","source":"table Monster { name:string; } root_type Monster;"}}' | nc localhost 9876

# Convert JSON to binary (base64 encoded)
echo '{"jsonrpc":"2.0","id":3,"method":"jsonToBinary","params":{"schema":"monster.fbs","json":"{\"name\":\"Orc\"}"}}' | nc localhost 9876

# Generate code
echo '{"jsonrpc":"2.0","id":4,"method":"generateCode","params":{"schema":"monster.fbs","language":"typescript"}}' | nc localhost 9876
```

### Available RPC Methods

| Method | Parameters | Description |
|--------|------------|-------------|
| `version` | - | Get FlatBuffers version |
| `addSchema` | `name`, `source` | Add schema from string |
| `addSchemaFile` | `path` | Add schema from file path |
| `removeSchema` | `name` | Remove schema by name |
| `listSchemas` | - | List loaded schema names |
| `jsonToBinary` | `schema`, `json` | Convert JSON to binary (base64) |
| `binaryToJson` | `schema`, `binary` | Convert binary (base64) to JSON |
| `convert` | `schema`, `data` | Auto-detect and convert |
| `generateCode` | `schema`, `language` | Generate code for language |
| `ping` | - | Health check |
| `stats` | - | Server statistics |

### Folder Watch Mode

Auto-convert files as they appear:

```bash
# Convert JSON files to binary
npx flatc-wasm --watch ./json_input --output ./bin_output --schema monster.fbs

# Convert binary files to JSON
npx flatc-wasm --watch ./bin_input --output ./json_output --schema monster.fbs --to-json
```

### Pipe Mode

Single-shot conversion via pipes:

```bash
# JSON to binary
echo '{"name":"Orc","hp":100}' | npx flatc-wasm --schema monster.fbs --to-binary > monster.bin

# Binary to JSON
cat monster.bin | npx flatc-wasm --schema monster.fbs --to-json

# Generate code
npx flatc-wasm --schema monster.fbs --generate typescript > monster.ts
```

---

## Examples

### Complete Conversion Example

```javascript
import createFlatcWasm from 'flatc-wasm';

async function example() {
  const flatc = await createFlatcWasm();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  // Helper to write string to WASM
  function writeString(str) {
    const bytes = encoder.encode(str);
    const ptr = flatc._malloc(bytes.length);
    flatc.HEAPU8.set(bytes, ptr);
    return [ptr, bytes.length];
  }

  // Define schema with multiple types
  const schema = `
    namespace RPG;

    enum Class : byte { Warrior, Mage, Rogue }

    struct Vec3 {
      x: float;
      y: float;
      z: float;
    }

    table Weapon {
      name: string;
      damage: int;
    }

    table Character {
      name: string (required);
      class: Class = Warrior;
      level: int = 1;
      position: Vec3;
      weapons: [Weapon];
    }

    root_type Character;
  `;

  // Add schema
  const [namePtr, nameLen] = writeString('rpg.fbs');
  const [srcPtr, srcLen] = writeString(schema);
  const schemaId = flatc._wasm_schema_add(namePtr, nameLen, srcPtr, srcLen);
  flatc._free(namePtr);
  flatc._free(srcPtr);

  if (schemaId < 0) {
    const errPtr = flatc._wasm_get_last_error();
    throw new Error(flatc.UTF8ToString(errPtr));
  }

  console.log('Schema ID:', schemaId);

  // Create character JSON
  const characterJson = JSON.stringify({
    name: "Aragorn",
    class: "Warrior",  // Can use string name
    level: 87,
    position: { x: 100.5, y: 50.0, z: 25.3 },
    weapons: [
      { name: "Anduril", damage: 150 },
      { name: "Dagger", damage: 30 }
    ]
  });

  // Convert to binary
  const [jsonPtr, jsonLen] = writeString(characterJson);
  const outLenPtr = flatc._malloc(4);

  const binPtr = flatc._wasm_json_to_binary(schemaId, jsonPtr, jsonLen, outLenPtr);
  flatc._free(jsonPtr);

  if (binPtr === 0) {
    flatc._free(outLenPtr);
    const errPtr = flatc._wasm_get_last_error();
    throw new Error(flatc.UTF8ToString(errPtr));
  }

  const binLen = flatc.getValue(outLenPtr, 'i32');
  const binary = flatc.HEAPU8.slice(binPtr, binPtr + binLen);
  flatc._free(outLenPtr);

  console.log('Binary size:', binary.length, 'bytes');
  console.log('Compression ratio:', (characterJson.length / binary.length).toFixed(2) + 'x');

  // Convert back to JSON
  const bin2Ptr = flatc._malloc(binary.length);
  flatc.HEAPU8.set(binary, bin2Ptr);
  const outLen2Ptr = flatc._malloc(4);

  const jsonOutPtr = flatc._wasm_binary_to_json(schemaId, bin2Ptr, binary.length, outLen2Ptr);
  flatc._free(bin2Ptr);

  if (jsonOutPtr === 0) {
    flatc._free(outLen2Ptr);
    const errPtr = flatc._wasm_get_last_error();
    throw new Error(flatc.UTF8ToString(errPtr));
  }

  const jsonOutLen = flatc.getValue(outLen2Ptr, 'i32');
  const jsonBytes = flatc.HEAPU8.slice(jsonOutPtr, jsonOutPtr + jsonOutLen);
  const jsonOut = decoder.decode(jsonBytes);
  flatc._free(outLen2Ptr);

  console.log('Round-trip JSON:', jsonOut);

  // Generate TypeScript code
  const codeLenPtr = flatc._malloc(4);
  const codePtr = flatc._wasm_generate_code(schemaId, 9, codeLenPtr);  // 9 = TypeScript

  if (codePtr) {
    const codeLen = flatc.getValue(codeLenPtr, 'i32');
    const codeBytes = flatc.HEAPU8.slice(codePtr, codePtr + codeLen);
    const code = decoder.decode(codeBytes);
    console.log('Generated TypeScript:\n', code.substring(0, 500) + '...');
  }
  flatc._free(codeLenPtr);

  // Cleanup
  flatc._wasm_schema_remove(schemaId);
}

example().catch(console.error);
```

### Wrapper Class Example

```javascript
import createFlatcWasm from 'flatc-wasm';

class FlatBuffersCompiler {
  constructor(module) {
    this.module = module;
    this.encoder = new TextEncoder();
    this.decoder = new TextDecoder();
    this.schemas = new Map();
  }

  static async create() {
    const module = await createFlatcWasm();
    return new FlatBuffersCompiler(module);
  }

  getVersion() {
    return this.module.getVersion();
  }

  addSchema(name, source) {
    const [namePtr, nameLen] = this._writeString(name);
    const [srcPtr, srcLen] = this._writeString(source);

    try {
      const id = this.module._wasm_schema_add(namePtr, nameLen, srcPtr, srcLen);
      if (id < 0) throw new Error(this._getLastError());
      this.schemas.set(name, id);
      return id;
    } finally {
      this.module._free(namePtr);
      this.module._free(srcPtr);
    }
  }

  removeSchema(name) {
    const id = this.schemas.get(name);
    if (id === undefined) throw new Error(`Schema '${name}' not found`);
    this.module._wasm_schema_remove(id);
    this.schemas.delete(name);
  }

  jsonToBinary(schemaName, json) {
    const id = this._getSchemaId(schemaName);
    const [jsonPtr, jsonLen] = this._writeString(json);
    const outLenPtr = this.module._malloc(4);

    try {
      const ptr = this.module._wasm_json_to_binary(id, jsonPtr, jsonLen, outLenPtr);
      if (!ptr) throw new Error(this._getLastError());
      const len = this.module.getValue(outLenPtr, 'i32');
      return this.module.HEAPU8.slice(ptr, ptr + len);
    } finally {
      this.module._free(jsonPtr);
      this.module._free(outLenPtr);
    }
  }

  binaryToJson(schemaName, binary) {
    const id = this._getSchemaId(schemaName);
    const binPtr = this._writeBytes(binary);
    const outLenPtr = this.module._malloc(4);

    try {
      const ptr = this.module._wasm_binary_to_json(id, binPtr, binary.length, outLenPtr);
      if (!ptr) throw new Error(this._getLastError());
      const len = this.module.getValue(outLenPtr, 'i32');
      return this.decoder.decode(this.module.HEAPU8.slice(ptr, ptr + len));
    } finally {
      this.module._free(binPtr);
      this.module._free(outLenPtr);
    }
  }

  generateCode(schemaName, language) {
    const id = this._getSchemaId(schemaName);
    const langId = typeof language === 'number' ? language : this._getLanguageId(language);
    const outLenPtr = this.module._malloc(4);

    try {
      const ptr = this.module._wasm_generate_code(id, langId, outLenPtr);
      if (!ptr) throw new Error(this._getLastError());
      const len = this.module.getValue(outLenPtr, 'i32');
      return this.decoder.decode(this.module.HEAPU8.slice(ptr, ptr + len));
    } finally {
      this.module._free(outLenPtr);
    }
  }

  _writeString(str) {
    const bytes = this.encoder.encode(str);
    const ptr = this.module._malloc(bytes.length);
    this.module.HEAPU8.set(bytes, ptr);
    return [ptr, bytes.length];
  }

  _writeBytes(data) {
    const ptr = this.module._malloc(data.length);
    this.module.HEAPU8.set(data, ptr);
    return ptr;
  }

  _getSchemaId(name) {
    const id = this.schemas.get(name);
    if (id === undefined) throw new Error(`Schema '${name}' not found`);
    return id;
  }

  _getLastError() {
    const ptr = this.module._wasm_get_last_error();
    return ptr ? this.module.UTF8ToString(ptr) : 'Unknown error';
  }

  _getLanguageId(name) {
    const map = {
      cpp: 0, 'c++': 0, csharp: 1, 'c#': 1, dart: 2, go: 3,
      java: 4, kotlin: 5, python: 6, rust: 7, swift: 8,
      typescript: 9, ts: 9, php: 10, jsonschema: 11, fbs: 12
    };
    const id = map[name.toLowerCase()];
    if (id === undefined) throw new Error(`Unknown language: ${name}`);
    return id;
  }
}

// Usage
const compiler = await FlatBuffersCompiler.create();
compiler.addSchema('game.fbs', 'table Player { name: string; } root_type Player;');

const binary = compiler.jsonToBinary('game.fbs', '{"name": "Hero"}');
const json = compiler.binaryToJson('game.fbs', binary);
const tsCode = compiler.generateCode('game.fbs', 'typescript');
```

---

## Building from Source

```bash
# Clone the repository
git clone https://github.com/google/flatbuffers.git
cd flatbuffers

# Configure CMake (fetches Emscripten automatically)
cmake -B build/wasm -S . -DFLATBUFFERS_BUILD_WASM=ON

# Build the npm package (single file with inlined WASM)
cmake --build build/wasm --target flatc_wasm_npm

# Output is in wasm/dist/
ls wasm/dist/
# flatc-wasm.cjs  flatc-wasm.d.ts  flatc-wasm.js

# Run tests
cd wasm && npm test
```

### CMake Targets

#### Demo/Webserver Targets (no Emscripten required)

These targets run the interactive demo webserver using pre-built WASM modules:

```bash
# Configure without WASM build
cmake -B build -S .

# Start the development webserver (http://localhost:3000)
cmake --build build --target wasm_demo

# Build the demo for production deployment
cmake --build build --target wasm_demo_build
```

| Target            | Description                                            |
|-------------------|--------------------------------------------------------|
| `wasm_demo`       | Start development webserver at `http://localhost:3000` |
| `wasm_demo_build` | Build demo for production (outputs to `wasm/docs/dist/`) |

#### WASM Build Targets (requires Emscripten)

These targets build the WASM modules from source:

```bash
# Configure with WASM build enabled
cmake -B build -S . -DFLATBUFFERS_BUILD_WASM=ON

# Build all WASM modules
cmake --build build --target wasm_build

# Build WASM and start webserver in one command
cmake --build build --target wasm_build_and_serve
```

| Target                 | Description                                             |
|------------------------|---------------------------------------------------------|
| `wasm_build`           | Build all WASM modules (flatc_wasm + flatc_wasm_wasi)   |
| `wasm_build_and_serve` | Build WASM modules then start development webserver     |
| `flatc_wasm`           | Build main WASM module (separate .js and .wasm files)   |
| `flatc_wasm_inline`    | Build single .js file with inlined WASM                 |
| `flatc_wasm_npm`       | Build NPM package (uses inline version)                 |
| `flatc_wasm_wasi`      | Build WASI standalone encryption module                 |

#### Test Targets

| Target                   | Description                      |
|--------------------------|----------------------------------|
| `flatc_wasm_test`        | Run basic WASM tests             |
| `flatc_wasm_test_all`    | Run comprehensive test suite     |
| `flatc_wasm_test_parity` | Run WASM vs native parity tests  |
| `flatc_wasm_benchmark`   | Run performance benchmarks       |

#### Browser Example Targets

| Target                 | Description                          |
|------------------------|--------------------------------------|
| `browser_wallet_serve` | Start crypto wallet demo (port 3000) |
| `browser_wallet_build` | Build wallet demo for production     |
| `browser_examples`     | Start all browser demos              |

---

### Releasing to npm

Releases run on a maintainer's machine. Merge the version change, push its tag, then run one command:

```bash
git tag wasm-v26.2.2 && git push origin wasm-v26.2.2
wasm/scripts/release-local.sh wasm-v26.2.2
```

It runs the tagged `npm-publish-wasm.yml` workflow with [act](https://github.com/nektos/act) and Docker, then publishes the package that run built and tested. npm opens the browser once for approval. `--dry-run` takes any pushed branch or tag and stops before npm.

## TypeScript Support

Full TypeScript definitions are included:

```typescript
import createFlatcWasm from 'flatc-wasm';
import type { FlatcWasm, SchemaFormat, Language, DataFormat } from 'flatc-wasm';

const flatc: FlatcWasm = await createFlatcWasm();

// All APIs are fully typed
const version: string = flatc.getVersion();
const handle = flatc.createSchema('test.fbs', schema);
const isValid: boolean = handle.valid();
```

---

## Aligned Binary Format

Aligned mode is a fixed-layout alternate encoding for bounded FlatBuffers schemas. It lowers tables into inline records with deterministic offsets, alignments, and strides so generated code can read data directly from shared memory or WASM linear memory.

This encoding is not the standard FlatBuffers wire format. It is a separate bounded layout that preserves the same logical field values for supported schemas.

### Why Use Aligned Format?

| Standard FlatBuffers | Aligned Format |
|---------------------|----------------|
| Variable-size tables with vtables | Fixed-size inline records |
| Offsets to heap objects | Constant field offsets |
| Dynamic strings and vectors | Bounded inline storage |
| Indirect table vectors | Constant-stride record arrays |

Use aligned format when you need:
- Direct TypedArray views into WASM linear memory
- Zero deserialization overhead
- Predictable memory layout for arrays of records
- C++/WASM and JavaScript/TypeScript interop

### Schema Bounds

Aligned mode requires bounded schemas for variable-length fields:

- `string` fields may use `aligned_max_length`; if omitted they default to 255 bytes
- `aligned_max_length` must be in the range `1..255`
- vector fields must declare `aligned_max_count`
- recursive or cyclic inline table graphs are rejected in v1

```fbs
namespace MyGame;

table Item {
  name:string (aligned_max_length: 32);
  damage:int;
}

union Payload { Item }

table Entity {
  id:uint;
  name:string (aligned_max_length: 24);
  tags:[string] (aligned_max_count: 4);
  inventory:[Item] (aligned_max_count: 8);
  payload:Payload;
}

root_type Entity;
```

### Layout Rules

- Every table becomes one fixed-size aligned record
- Nullable and optional fields use a presence bitmap at the start of the record
- Strings are stored as `uint8 length + data[MaxLength]`
- Vectors are stored as `uint32 length + inline storage for aligned_max_count elements`
- Vector element stride is constant, so arrays are indexable as `base + i * stride`
- Unions are stored as discriminator plus inline payload sized to the maximum member
- Nested tables are fully inlined into the parent record

### Native CLI Usage

Prefer the standard language flags with `--aligned`:

```bash
flatc --cpp --aligned schema.fbs
flatc --ts --aligned schema.fbs
flatc --go --aligned schema.fbs
flatc --python --aligned schema.fbs
flatc --rust --aligned schema.fbs
flatc --java --aligned schema.fbs
flatc --csharp --aligned schema.fbs
flatc --kotlin --aligned schema.fbs
flatc --dart --aligned schema.fbs
flatc --swift --aligned schema.fbs
flatc --php --aligned schema.fbs
```

The shared aligned pipeline now backs the standard `--<lang> --aligned` path for C++, TypeScript, Go, Python, Rust, Java, C#, Kotlin/KMP, Dart, Swift, and PHP.

The legacy compatibility wrapper is still available and produces the combined aligned bundle:

```bash
flatc --aligned schema.fbs
```

### WASM Usage

Use the same aligned mode through `FlatcRunner.generateCode()`:

```javascript
import { FlatcRunner } from 'flatc-wasm';

const runner = await FlatcRunner.init();
const schemaInput = {
  entry: '/game.fbs',
  files: {
    '/game.fbs': `
      namespace MyGame;
      table Entity {
        id:uint;
        name:string (aligned_max_length: 24);
        tags:[string] (aligned_max_count: 4);
      }
      root_type Entity;
    `,
  },
};

const cpp = runner.generateCode(schemaInput, 'cpp', { aligned: true });
const ts = runner.generateCode(schemaInput, 'ts', { aligned: true });
const go = runner.generateCode(schemaInput, 'go', { aligned: true });
const rust = runner.generateCode(schemaInput, 'rust', { aligned: true });
```

The compatibility helper is still available if you want the historical bundle in one call:

```javascript
const { cpp, ts, js, layouts } = await runner.generateAlignedCode(schemaInput);
```

### Aligned Codegen Module

`flatc-wasm/aligned-codegen` remains a convenience wrapper for the legacy bundled output:

```javascript
import { generateAlignedCode, parseSchema } from 'flatc-wasm/aligned-codegen';

const schema = `
namespace MyGame;

table Entity {
  id:uint;
  name:string (aligned_max_length: 24);
  tags:[string] (aligned_max_count: 4);
  health:int;
}
`;

const result = generateAlignedCode(schema);
console.log(result.cpp);
console.log(result.ts);
console.log(result.js);
```

### Supported Types

| Type | Size | Notes |
|------|------|-------|
| `bool` | 1 byte | |
| `byte`, `ubyte`, `int8`, `uint8` | 1 byte | |
| `short`, `ushort`, `int16`, `uint16` | 2 bytes | |
| `int`, `uint`, `int32`, `uint32`, `float` | 4 bytes | |
| `long`, `ulong`, `int64`, `uint64`, `double` | 8 bytes | |
| `[type:N]` | N × size | Fixed-size arrays |
| `[ubyte:0x100]` | 256 bytes | Hex array sizes |
| `string` | `1 + MaxLength` | Defaults to `1 + 255` in aligned mode |
| `vector<T>` | `4 + MaxCount * stride` | Requires `aligned_max_count` |
| `union` | variable | Discriminator plus max-sized inline payload |

### Generated Code Example

**C++ Header:**
```cpp
#pragma once
#include <cstdint>

namespace MyGame {
namespace Aligned {

struct Entity {
  uint8_t __presence[1];
  uint32_t id;
  ::flatbuffers::aligned_runtime::AlignedString<24> name;
  ::flatbuffers::aligned_runtime::AlignedVector<
      ::flatbuffers::aligned_runtime::AlignedString<255>, 4> tags;
  int32_t health;

  bool has_name() const;
};

}  // namespace Aligned
}  // namespace MyGame
```

**TypeScript:**
```typescript
export class Entity {
  static readonly SIZE = 1056;
  static readonly ALIGN = 4;

  get id(): number {
    return this.view.getUint32(this.offset + 4, true);
  }

  get name(): string | null {
    if (!this.hasname()) { return null; }
    return __decodeString(this.view, this.offset + 8, 24);
  }

  get tags(): Array<string> {
    const length = Math.min(this.view.getUint32(this.offset + 36, true), 4);
    const result = [];
    for (let i = 0; i < length; ++i) {
      result.push(__decodeString(this.view, this.offset + 40 + i * 256, 255));
    }
    return result;
  }
}
```

### WASM Interop Example

```javascript
// JavaScript side
import { Entity } from './aligned_types.mjs';

// Get WASM memory buffer
const memory = wasmInstance.exports.memory;
const entityPtr = wasmInstance.exports.get_entity_array();
const count = wasmInstance.exports.get_entity_count();

// Create views directly into WASM memory
for (let i = 0; i < count; i++) {
  const entity = Entity.fromPointer(memory.buffer, entityPtr + i * Entity.SIZE);
  console.log(`Entity ${i}: id=${entity.id}, name=${entity.name}`);
}
```

```cpp
// C++ WASM side
#include "aligned_types.h"

static Entity entities[1000];

extern "C" {
  Entity* get_entity_array() { return entities; }
  int get_entity_count() { return 1000; }

  void set_entity_name(size_t index, const std::string& value) {
    entities[index].name.set(value);
    entities[index].set_has_name(true);
  }
}
```

### Sharing Arrays Between WASM Modules

Since aligned records are fixed-size, arrays are naturally constant-stride. For top-level arrays shared between WASM modules or across the JS/WASM boundary, you still need to communicate record counts **out-of-band**.

#### Pattern 1: Pointer + Count (Recommended)

The simplest pattern - pass the pointer and count as separate values:

```cpp
// C++ WASM module
static Cartesian3 positions[10000];
static uint32_t position_count = 0;

extern "C" {
  Cartesian3* get_positions() { return positions; }
  uint32_t get_position_count() { return position_count; }
}
```

```typescript
// TypeScript consumer
const ptr = wasm.exports.get_positions();
const count = wasm.exports.get_position_count();
const positions = Cartesian3ArrayView.fromMemory(wasm.exports.memory, ptr, count);

for (const pos of positions) {
  console.log(`(${pos.x}, ${pos.y}, ${pos.z})`);
}
```

#### Pattern 2: Index-Based Lookup (Fixed Offset Known)

When struct size is known at compile time, store **indices** separately and compute offsets on access. This is ideal for sparse access, cross-references between arrays, or when indices are embedded in other structures.

```fbs
// Schema with cross-references via indices
namespace Space;

struct Cartesian3 {
  x: double;
  y: double;
  z: double;
}

// Satellite references positions by index, not pointer
table Satellite {
  norad_id: uint32;
  name: string;
  position_index: uint32;    // Index into positions array
  velocity_index: uint32;    // Index into velocities array
}

// Observation references multiple satellites by index
table Observation {
  timestamp: double;
  satellite_indices: [uint32:64];  // Up to 64 satellite indices
  satellite_count: uint32;
}
```

```cpp
// C++ - Dense arrays with index-based access
#include "space_aligned.h"

// Dense arrays in linear memory
static Cartesian3 positions[10000];
static Cartesian3 velocities[10000];
static Satellite satellites[1000];

extern "C" {
  // Export base pointers
  Cartesian3* get_positions_base() { return positions; }
  Cartesian3* get_velocities_base() { return velocities; }
  Satellite* get_satellites_base() { return satellites; }

  // Get position for a satellite (by satellite index)
  Cartesian3* get_satellite_position(uint32_t sat_idx) {
    uint32_t pos_idx = satellites[sat_idx].position_index;
    return &positions[pos_idx];
  }
}
```

```typescript
// TypeScript - Index-based random access
import { Cartesian3View, SatelliteView, CARTESIAN3_SIZE, SATELLITE_SIZE } from './space_aligned.mjs';

class SpaceDataManager {
  private memory: WebAssembly.Memory;
  private positionsBase: number;
  private velocitiesBase: number;
  private satellitesBase: number;

  constructor(wasm: WasmExports) {
    this.memory = wasm.memory;
    this.positionsBase = wasm.get_positions_base();
    this.velocitiesBase = wasm.get_velocities_base();
    this.satellitesBase = wasm.get_satellites_base();
  }

  // Direct index lookup - O(1) access
  getPositionByIndex(index: number): Cartesian3View {
    const offset = this.positionsBase + index * CARTESIAN3_SIZE;
    return Cartesian3View.fromMemory(this.memory, offset);
  }

  getVelocityByIndex(index: number): Cartesian3View {
    const offset = this.velocitiesBase + index * CARTESIAN3_SIZE;
    return Cartesian3View.fromMemory(this.memory, offset);
  }

  getSatelliteByIndex(index: number): SatelliteView {
    const offset = this.satellitesBase + index * SATELLITE_SIZE;
    return SatelliteView.fromMemory(this.memory, offset);
  }

  // Follow index reference from satellite to its position
  getSatellitePosition(satIndex: number): Cartesian3View {
    const sat = this.getSatelliteByIndex(satIndex);
    const posIndex = sat.position_index;
    return this.getPositionByIndex(posIndex);
  }

  // Batch lookup - get positions for multiple satellites
  getPositionsForSatellites(satIndices: number[]): Cartesian3View[] {
    return satIndices.map(satIdx => {
      const sat = this.getSatelliteByIndex(satIdx);
      return this.getPositionByIndex(sat.position_index);
    });
  }
}

// Usage
const manager = new SpaceDataManager(wasmExports);

// Direct access by known index
const pos = manager.getPositionByIndex(42);
console.log(`Position 42: (${pos.x}, ${pos.y}, ${pos.z})`);

// Follow cross-reference
const satPos = manager.getSatellitePosition(0);
console.log(`Satellite 0 position: (${satPos.x}, ${satPos.y}, ${satPos.z})`);
```

#### Pattern 3: Indices Embedded in Header Struct

Store indices in a metadata structure that references into data arrays:

```fbs
// Manifest with indices into data arrays
table EphemerisManifest {
  // Metadata
  epoch_start: double;
  epoch_end: double;
  step_seconds: double;

  // Indices into the points array (one range per satellite)
  satellite_start_indices: [uint32:100];  // Start index for each satellite
  satellite_point_counts: [uint32:100];   // Point count for each satellite
  satellite_count: uint32;
}

struct EphemerisPoint {
  jd: double;
  x: double;
  y: double;
  z: double;
  vx: double;
  vy: double;
  vz: double;
}
```

```typescript
// TypeScript - Navigate using manifest indices
import {
  EphemerisManifestView,
  EphemerisPointView,
  EphemerisPointArrayView,
  EPHEMERISPOINT_SIZE
} from './ephemeris_aligned.mjs';

class EphemerisReader {
  private manifest: EphemerisManifestView;
  private pointsBase: number;
  private memory: WebAssembly.Memory;

  constructor(memory: WebAssembly.Memory, manifestPtr: number, pointsPtr: number) {
    this.memory = memory;
    this.manifest = EphemerisManifestView.fromMemory(memory, manifestPtr);
    this.pointsBase = pointsPtr;
  }

  // Get all points for a specific satellite
  getSatellitePoints(satIndex: number): EphemerisPointArrayView {
    // Read start index and count from manifest
    const startIdx = this.manifest.satellite_start_indices[satIndex];
    const count = this.manifest.satellite_point_counts[satIndex];

    // Calculate byte offset: base + startIdx * structSize
    const offset = this.pointsBase + startIdx * EPHEMERISPOINT_SIZE;

    return new EphemerisPointArrayView(this.memory.buffer, offset, count);
  }

  // Get specific point by satellite and time index
  getPoint(satIndex: number, timeIndex: number): EphemerisPointView {
    const startIdx = this.manifest.satellite_start_indices[satIndex];
    const globalIdx = startIdx + timeIndex;
    const offset = this.pointsBase + globalIdx * EPHEMERISPOINT_SIZE;
    return EphemerisPointView.fromMemory(this.memory, offset);
  }

  // Iterate all satellites
  *iterateSatellites(): Generator<{index: number, points: EphemerisPointArrayView}> {
    const count = this.manifest.satellite_count;
    for (let i = 0; i < count; i++) {
      yield { index: i, points: this.getSatellitePoints(i) };
    }
  }
}

// Usage
const reader = new EphemerisReader(memory, manifestPtr, pointsPtr);

// Get ISS ephemeris (satellite 0)
const issPoints = reader.getSatellitePoints(0);
console.log(`ISS has ${issPoints.length} ephemeris points`);

// Get specific point
const point = reader.getPoint(0, 100);  // Satellite 0, time index 100
console.log(`Position at t=100: (${point.x}, ${point.y}, ${point.z})`);
```

#### Pattern 4: Pre-computed Offset Table

For variable-sized records or complex layouts, pre-compute byte offsets:

```fbs
// Offset table for complex data
table DataDirectory {
  record_count: uint32;
  byte_offsets: [uint32:10000];  // Byte offset of each record
  byte_sizes: [uint32:10000];    // Size of each record (if variable)
}
```

```typescript
// TypeScript - Use pre-computed offsets
class OffsetTableReader<T> {
  constructor(
    private memory: WebAssembly.Memory,
    private directory: DataDirectoryView,
    private dataBase: number,
    private viewFactory: (buffer: ArrayBuffer, offset: number) => T
  ) {}

  get(index: number): T {
    const byteOffset = this.directory.byte_offsets[index];
    return this.viewFactory(this.memory.buffer, this.dataBase + byteOffset);
  }

  getSize(index: number): number {
    return this.directory.byte_sizes[index];
  }

  get length(): number {
    return this.directory.record_count;
  }
}
```

### Real-World Example: Satellite Ephemeris

Complete example for sharing orbital data between WASM propagation and JS visualization:

```fbs
// satellite_ephemeris.fbs
namespace Astrodynamics;

struct StateVector {
  x: double;   // km (ECI)
  y: double;
  z: double;
  vx: double;  // km/s
  vy: double;
  vz: double;
}

struct EphemerisPoint {
  julian_date: double;
  state: StateVector;
}

// Manifest stores indices, data is in separate dense array
table EphemerisManifest {
  satellite_ids: [uint32:100];
  start_indices: [uint32:100];    // Index into points array
  point_counts: [uint32:100];     // How many points per satellite
  total_satellites: uint32;
  total_points: uint32;
}
```

```cpp
// propagator.cpp
#include "ephemeris_aligned.h"

static EphemerisManifest manifest;
static EphemerisPoint points[1000000];  // 1M points max

extern "C" {
  EphemerisManifest* get_manifest() { return &manifest; }
  EphemerisPoint* get_points_base() { return points; }

  // Add satellite ephemeris
  void add_satellite_ephemeris(uint32_t norad_id, EphemerisPoint* pts, uint32_t count) {
    uint32_t sat_idx = manifest.total_satellites++;
    uint32_t start_idx = manifest.total_points;

    manifest.satellite_ids[sat_idx] = norad_id;
    manifest.start_indices[sat_idx] = start_idx;
    manifest.point_counts[sat_idx] = count;

    // Copy points to dense array
    memcpy(&points[start_idx], pts, count * sizeof(EphemerisPoint));
    manifest.total_points += count;
  }
}
```

```typescript
// visualizer.ts
import {
  EphemerisManifestView,
  EphemerisPointView,
  StateVectorView,
  EPHEMERISPOINT_SIZE
} from './ephemeris_aligned.mjs';

class EphemerisVisualizer {
  private manifest: EphemerisManifestView;
  private pointsBase: number;
  private memory: WebAssembly.Memory;

  constructor(wasm: WasmExports) {
    this.memory = wasm.memory;
    this.manifest = EphemerisManifestView.fromMemory(
      this.memory,
      wasm.get_manifest()
    );
    this.pointsBase = wasm.get_points_base();
  }

  // Get position at specific time for satellite
  getPositionAtIndex(satIndex: number, timeIndex: number): StateVectorView {
    const startIdx = this.manifest.start_indices[satIndex];
    const pointOffset = this.pointsBase + (startIdx + timeIndex) * EPHEMERISPOINT_SIZE;

    // StateVector is at offset 8 within EphemerisPoint (after julian_date)
    const pt = EphemerisPointView.fromMemory(this.memory, pointOffset);
    return pt.state;  // Returns view into the state field
  }

  // Render all satellites at current time
  render(ctx: CanvasRenderingContext2D, timeIndex: number) {
    const satCount = this.manifest.total_satellites;

    for (let i = 0; i < satCount; i++) {
      const pointCount = this.manifest.point_counts[i];
      if (timeIndex >= pointCount) continue;

      const state = this.getPositionAtIndex(i, timeIndex);

      // Simple orthographic projection
      const screenX = ctx.canvas.width/2 + state.x / 100;
      const screenY = ctx.canvas.height/2 - state.y / 100;

      ctx.fillStyle = '#0f0';
      ctx.fillRect(screenX - 2, screenY - 2, 4, 4);
    }
  }
}
```

#### Memory Layout Summary

```
┌─────────────────────────────────────────────────────────────┐
│ EphemerisManifest (at manifest_ptr)                         │
│ ├─ satellite_ids[100]    - NORAD catalog numbers            │
│ ├─ start_indices[100]    - Index into points array          │
│ ├─ point_counts[100]     - Points per satellite             │
│ ├─ total_satellites      - Active satellite count           │
│ └─ total_points          - Total points in array            │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│ EphemerisPoint[] (at points_base)                           │
│                                                             │
│ Satellite 0: indices [0, point_counts[0])                   │
│ ├─ points[0]: {jd, x, y, z, vx, vy, vz}                     │
│ ├─ points[1]: ...                                           │
│ └─ points[point_counts[0]-1]                                │
│                                                             │
│ Satellite 1: indices [start_indices[1], ...)                │
│ ├─ points[start_indices[1]]: ...                            │
│ └─ ...                                                      │
│                                                             │
│ Access formula:                                             │
│   offset = points_base + (start_indices[sat] + time) * 56   │
│   where 56 = EPHEMERISPOINT_SIZE                            │
└─────────────────────────────────────────────────────────────┘
```

---

## Encryption

flatc-wasm supports per-field AES-256-CTR encryption for FlatBuffer data. Fields marked with the `(encrypted)` attribute are transparently encrypted and decrypted, with key derivation via HKDF so each field gets a unique key/IV pair.

### Generated Code Encryption Support

The C#, Dart, Go, Java, Kotlin, Lobster, PHP, Python, Rust and Swift
generators emit, for every table that has or reaches an `(encrypted)` field,
buffer-level functions that encrypt and decrypt field-encryption format 3
exactly as flatc-wasm and the C++ `EncryptBuffer`/`DecryptBuffer` do (the same
ciphertext, byte for byte), for example `Node.DecryptBuffer(buf, key,
record_index)` in Python or `NodeDecryptBuffer(buf, key, recordIndex)` in Go.
Their crypto is the language's standard library, or a pure implementation
where there is none (Dart, Lobster, Python AES, Rust, Swift), so the generated
code needs no package. Read the decrypted buffer with the ordinary accessors.
C++ uses `DecryptBuffer`, and TypeScript and JavaScript use this package.
`flatc` refuses a schema whose `(encrypted)` fields format 3 cannot encrypt.
See the field-encryption documentation for each language's signatures.

### Per-Field Encryption

Mark fields in your schema with the `(encrypted)` attribute:

```fbs
table UserRecord {
  id: uint64;
  name: string;
  ssn: string (encrypted);
  credit_card: string (encrypted);
  email: string;
}
root_type UserRecord;
```

When encryption is active, only the `ssn` and `credit_card` fields are encrypted. Other fields remain in plaintext, allowing indexing and queries on non-sensitive data.

**How it works (field-encryption format 3, `EncryptionHeader.version` 3):**
- A shared secret is derived via ECDH (X25519, secp256k1, P-256, or P-384)
- HKDF derives a unique AES-256 session key using the context string
- Each record gets a buffer key: `HKDF-SHA256(session key, "flatbuffers-buffer-v3" || BE32(recordIndex))`
- Every encrypted field instance (in the root table, nested tables, vectors of tables and union members) is AES-256-CTR encrypted with the buffer key and the IV `BE32(position of its first byte) || 12 zero bytes`, so no two instances share a key stream, even two fields with the same id in nested tables
- An `(encrypted)` table, vector of tables or union is refused, never left in plaintext: mark the fields inside it instead
- An `EncryptionHeader` FlatBuffer stores the ephemeral public key, algorithm metadata, starting nonce and format version

Format 2 (`EncryptionHeader.version` 2, flatc-wasm 26.1.34) keyed each field by its field id and record index only, so equal-id fields in nested tables shared a key stream. `generateJSONDecrypted` still decrypts it; nothing writes it any more.

### Encryption Sessions & Nonce Management

flatc-wasm uses a **nonce incrementor** system to ensure cryptographic security when encrypting multiple fields or records. This prevents nonce reuse, which would compromise AES-CTR mode security.

#### Starting an Encrypted Session

To decrypt data, the recipient must first receive the `EncryptionHeader`. This header contains:

1. **Ephemeral public key** - For ECDH key derivation
2. **Starting nonce (`nonceStart`)** - 12-byte random value generated via CSPRNG
3. **Algorithm metadata** - Key exchange, symmetric cipher, and KDF identifiers
4. **Optional context** - Domain separation string for HKDF

```javascript
import { EncryptionContext, generateNonceStart } from 'flatc-wasm';

// === Sender establishes session ===
const ctx = EncryptionContext.forEncryption(recipientPublicKey, {
  algorithm: 'x25519',
  context: 'my-app-v1',
  // nonceStart auto-generated if not provided
});

// Get the header to send to recipient FIRST
const header = ctx.getHeader();
const headerJSON = ctx.getHeaderJSON();

// Send header before any encrypted data
await sendToRecipient(header);

// Now encrypt records
for (let i = 0; i < records.length; i++) {
  ctx.setRecordIndex(i);
  const encrypted = encryptRecord(records[i], ctx);
  await sendToRecipient(encrypted);
}
```

#### Nonce Derivation Algorithm

`deriveNonce` and `deriveFieldNonce` are utilities for your own framing. The
field cipher does not use `nonceStart`: format 3 keys each field instance by
the record index and its position in the buffer (see "How it works" above).

Each field in each record gets a unique 96-bit nonce derived via big-endian addition:

```
derived_nonce = nonceStart + (recordIndex × 65536 + fieldId)
```

This ensures:

- **No nonce reuse** - Every (recordIndex, fieldId) pair produces a unique nonce
- **Deterministic derivation** - Same inputs always produce the same nonce
- **Efficient computation** - Simple 96-bit addition with carry

```javascript
import { deriveNonce, generateNonceStart, NONCE_SIZE } from 'flatc-wasm';

// Generate random starting nonce (12 bytes)
const nonceStart = generateNonceStart();

// Derive nonce for record 0, field 0
const nonce0 = deriveNonce(nonceStart, 0);

// Derive nonce for record 5, field 3
// Combined index = 5 * 65536 + 3 = 327683
const nonce5_3 = deriveNonce(nonceStart, 5 * 65536 + 3);

// Using EncryptionContext (recommended)
const ctx = new EncryptionContext(key, nonceStart);
const fieldNonce = ctx.deriveFieldNonce(fieldId, recordIndex);
```

#### Offline & Out-of-Order Decryption

Because nonce derivation is deterministic, encrypted records can be decrypted:

1. **Offline** - No connection to the sender required after receiving the header
2. **Out of order** - Records can arrive or be processed in any sequence
3. **Partially** - Only specific records/fields need to be decrypted
4. **In parallel** - Multiple workers can decrypt different records simultaneously

```javascript
// === Recipient receives header first ===
const ctx = EncryptionContext.forDecryption(
  myPrivateKey,
  receivedHeader,
  'my-app-v1'
);

// Records can arrive out of order - just set the correct index
ctx.setRecordIndex(42);  // Decrypt record 42 first
const record42 = decryptRecord(encryptedData42, ctx);

ctx.setRecordIndex(7);   // Then decrypt record 7
const record7 = decryptRecord(encryptedData7, ctx);

// Or decrypt in parallel with separate contexts
const workers = records.map((data, index) => {
  return decryptInWorker(data, index, receivedHeader, myPrivateKey);
});
await Promise.all(workers);
```

#### Unknown Record Index Recovery

If the record index is lost (e.g., packet loss without sequence numbers), the recipient can still decrypt by trying sequential indices:

```javascript
async function recoverAndDecrypt(encryptedData, ctx, maxAttempts = 1000) {
  for (let i = 0; i < maxAttempts; i++) {
    try {
      ctx.setRecordIndex(i);
      const decrypted = await tryDecrypt(encryptedData, ctx);
      // Validate decrypted data (e.g., check FlatBuffer structure)
      if (isValidFlatBuffer(decrypted)) {
        console.log(`Recovered at recordIndex ${i}`);
        return { data: decrypted, recordIndex: i };
      }
    } catch {
      // Wrong index, try next
    }
  }
  throw new Error('Could not recover record index');
}
```

**Note:** For production use, include the record index in your message framing or use authenticated encryption (AEAD) to detect incorrect indices immediately.

#### Security: Why Nonce Incrementing Matters

AES-CTR mode generates a keystream by encrypting a counter with the key. The ciphertext is `plaintext XOR keystream`. If the same (key, nonce) pair is used twice:

```text
ciphertext1 XOR ciphertext2 = plaintext1 XOR plaintext2
```

This leaks information about both plaintexts. An attacker with two ciphertexts encrypted with the same nonce can:

- Recover plaintext if one message is known
- Perform statistical analysis on the XOR of plaintexts
- Potentially recover both plaintexts with enough ciphertext pairs

The nonce incrementor guarantees a unique nonce for every field in every record, preventing this attack class entirely.

### FlatcRunner Encryption API

The `FlatcRunner` class provides high-level encryption methods:

```javascript
import { FlatcRunner } from 'flatc-wasm';

const flatc = await FlatcRunner.init();

const schema = {
  entry: '/user.fbs',
  files: {
    '/user.fbs': `
      table UserRecord {
        id: uint64;
        name: string;
        ssn: string (encrypted);
      }
      root_type UserRecord;
    `
  }
};

const json = JSON.stringify({ id: 1, name: 'Alice', ssn: '123-45-6789' });

// Encrypt: JSON → encrypted FlatBuffer
const { header, data } = flatc.generateBinaryEncrypted(schema, json, {
  publicKey: recipientPublicKey,   // Uint8Array (32 bytes for X25519)
  algorithm: 'x25519',            // Key exchange algorithm
  context: 'user-records',        // Optional HKDF domain separation
});

// Decrypt: encrypted FlatBuffer → JSON
const decryptedJson = flatc.generateJSONDecrypted(schema, { path: '/user.bin', data }, {
  privateKey: recipientPrivateKey, // Uint8Array
  header: header,                  // EncryptionHeader from encrypt step
});

console.log(JSON.parse(decryptedJson));
// { id: 1, name: 'Alice', ssn: '123-45-6789' }
```

#### Encryption Options

```javascript
// GenerateBinaryEncrypted options
{
  publicKey: Uint8Array,            // Recipient's public key (required)
  algorithm: 'x25519' | 'secp256k1', // Default: 'x25519'
  context: 'my-app',               // HKDF context for domain separation
}

// GenerateJSONDecrypted options
{
  privateKey: Uint8Array,           // Recipient's private key (required)
  header: Uint8Array,               // The header generateBinaryEncrypted returned (required)
}
```

The schema's `(encrypted)` attributes select the fields; a `fields` list is
refused. Every instance of an `(encrypted)` field is AES-256-CTR encrypted in
place with its own key stream (format 3: the buffer key of record 0 and an IV
from the instance's position), so `data` stays a valid FlatBuffer (the
`generateBinary` output without a size prefix). `header` is the UTF-8 JSON of
the EncryptionHeader (`EncryptionContext#getHeaderJSON()`, version 3), so
`EncryptionContext.forDecryption` with `encryptionHeaderFromJSON(header)` and
`decryptFieldAt(data, offset, length)` per field also decrypt it.
`generateJSONDecrypted` reads the header's version and also decrypts format-2
data from flatc-wasm 26.1.34.

### Streaming Encryption

The `StreamingDispatcher` supports persistent encryption sessions for processing multiple messages:

```javascript
import { StreamingDispatcher } from 'flatc-wasm';

const dispatcher = new StreamingDispatcher(wasmModule);

// Enable encryption for the session
dispatcher.setEncryption(recipientPublicKey, {
  algorithm: 'x25519',
  context: 'stream-session',
});

// All subsequent messages are encrypted/decrypted automatically
dispatcher.dispatch(messageBuffer);

// Check encryption status
console.log(dispatcher.isEncryptionActive()); // true

// Disable encryption (securely zeros key material)
dispatcher.clearEncryption();
```

### Encryption Configuration

The encryption configuration is defined as a FlatBuffer schema (`encryption_config.fbs`):

```fbs
enum DataFormat : byte { FlatBuffer, JSON }
enum EncryptionDirection : byte { Encrypt, Decrypt }

table EncryptionConfig {
  recipient_public_key: [ubyte];
  algorithm: string;          // "x25519", "secp256k1", "p256", "p384"
  field_names: [string];      // Fields to encrypt (empty = use schema attributes)
  context: string;            // HKDF domain separation
  fips_mode: bool = false;
  direction: EncryptionDirection = Encrypt;
  private_key: [ubyte];       // For decryption
}
```

The `EncryptionHeader` stored with encrypted data:

```fbs
enum KeyExchangeAlgorithm : byte { X25519, Secp256k1, P256, P384 }

table EncryptionHeader {
  version: ubyte = 2;                    // Field-encryption format: 3 (per-instance key streams), 2 (legacy)
  key_exchange: KeyExchangeAlgorithm;
  ephemeral_public_key: [ubyte] (required);
  nonce_start: [ubyte] (required);       // 12-byte starting nonce (CSPRNG)
  context: string;
  timestamp: ulong;                      // Unix epoch milliseconds
}
```

### FIPS Mode

For environments requiring FIPS 140-2 compliance, build with OpenSSL instead of Crypto++:

```bash
cmake -B build/wasm -S . \
  -DFLATBUFFERS_BUILD_WASM=ON \
  -DFLATBUFFERS_WASM_USE_OPENSSL=ON

cmake --build build/wasm --target flatc_wasm_npm
```

When FIPS mode is enabled:
- All cryptographic operations use OpenSSL EVP APIs
- AES-256-CTR via `EVP_aes_256_ctr()`
- HKDF via `EVP_PKEY_derive()` with `EVP_PKEY_HKDF`
- X25519, P-256, P-384 ECDH via `EVP_PKEY_derive()`
- Ed25519 and ECDSA signatures via `EVP_DigestSign`/`EVP_DigestVerify`

To use FIPS mode at runtime, set `fips: true` in encryption options:

```javascript
const { header, data } = flatc.generateBinaryEncrypted(schema, json, {
  publicKey: recipientPublicKey,
  algorithm: 'p256',
  fips: true,
});
```

### Supported Key Exchange Algorithms

| Algorithm | Key Size | Curve | Use Case |
|-----------|----------|-------|----------|
| `x25519` | 32 bytes | Curve25519 | Default, fast, modern |
| `secp256k1` | 33 bytes (compressed) | secp256k1 | Bitcoin/blockchain compatibility |
| `p256` | 33 bytes (compressed) | NIST P-256 | FIPS compliance, broad support |
| `p384` | 49 bytes (compressed) | NIST P-384 | Higher security margin |

### Encryption Module API (`encryption.mjs`)

The `encryption.mjs` module provides a complete JavaScript API for all cryptographic operations, wrapping the WASM binary with type-safe, memory-safe helpers. All functions are re-exported from the main `flatc-wasm` package entry point.

#### Initialization

```javascript
import {
  loadEncryptionWasm,
  isInitialized,
  hasCryptopp,
  getVersion,
} from 'flatc-wasm';

// Must be called before any crypto operation
await loadEncryptionWasm();

console.log(isInitialized());  // true
console.log(getVersion());     // "2.0.0"
console.log(hasCryptopp());    // true (if built with Crypto++)
```

#### Constants

```javascript
import {
  KEY_SIZE,              // 32 (AES-256 key)
  IV_SIZE,               // 16 (AES-CTR IV)
  NONCE_SIZE,            // 12 (nonce for derivation)
  SHA256_SIZE,           // 32
  HMAC_SIZE,             // 32
  X25519_PRIVATE_KEY_SIZE,   // 32
  X25519_PUBLIC_KEY_SIZE,    // 32
  SECP256K1_PRIVATE_KEY_SIZE, // 32
  SECP256K1_PUBLIC_KEY_SIZE,  // 33 (compressed)
  P384_PRIVATE_KEY_SIZE,     // 48
  P384_PUBLIC_KEY_SIZE,      // 49 (compressed)
  ED25519_PRIVATE_KEY_SIZE,  // 64 (seed + public)
  ED25519_PUBLIC_KEY_SIZE,   // 32
  ED25519_SIGNATURE_SIZE,    // 64
} from 'flatc-wasm';
```

#### Error Handling

```javascript
import { CryptoError, CryptoErrorCode } from 'flatc-wasm';

try {
  encryptBytes(data, shortKey, iv);
} catch (e) {
  if (e instanceof CryptoError) {
    console.log(e.code);    // 'INVALID_KEY'
    console.log(e.message); // 'Key must be 32 bytes, got 16'
  }
}

// Available error codes:
// UNINITIALIZED, INVALID_KEY, INVALID_IV, INVALID_INPUT,
// WASM_ERROR, KEY_GENERATION_FAILED, ECDH_FAILED,
// SIGN_FAILED, VERIFY_FAILED, AUTHENTICATION_FAILED
```

#### Hash Functions

```javascript
import { sha256, hkdf, hmacSha256, hmacSha256Verify } from 'flatc-wasm';

// SHA-256
const hash = sha256(new TextEncoder().encode('Hello'));

// HKDF-SHA256 key derivation
const derived = hkdf(inputKeyMaterial, salt, info, 32);

// HMAC-SHA256
const mac = hmacSha256(key, data);
const valid = hmacSha256Verify(key, data, mac);
```

#### AES-256-CTR Encryption

```javascript
import {
  encryptBytes, decryptBytes,           // In-place
  encryptBytesCopy, decryptBytesCopy,   // Non-destructive
  clearIVTracking, clearAllIVTracking,  // IV reuse tracking
} from 'flatc-wasm';

// In-place encryption (modifies buffer)
const data = new TextEncoder().encode('Secret');
encryptBytes(data, key, iv);
decryptBytes(data, key, iv);  // data restored

// Non-destructive (returns new buffer)
const { ciphertext, iv: generatedIV } = encryptBytesCopy(plaintext, key);
const decrypted = decryptBytesCopy(ciphertext, key, generatedIV);

// IV tracking prevents accidental nonce reuse
clearIVTracking(key);     // Clear tracking for one key
clearAllIVTracking();     // Clear all tracking
```

#### Authenticated Encryption (AES-CTR + HMAC-SHA256)

```javascript
import { encryptAuthenticated, decryptAuthenticated } from 'flatc-wasm';

// Encrypt with authentication (IV + ciphertext + MAC)
const sealed = encryptAuthenticated(plaintext, key);
const opened = decryptAuthenticated(sealed, key);

// With additional authenticated data (AAD)
const sealed = encryptAuthenticated(plaintext, key, aad);
const opened = decryptAuthenticated(sealed, key, aad);
// Throws CryptoError with code 'AUTHENTICATION_FAILED' on tampering
```

#### X25519 Key Exchange

```javascript
import {
  x25519GenerateKeyPair,
  x25519SharedSecret,
  x25519DeriveKey,
} from 'flatc-wasm';

const alice = x25519GenerateKeyPair();
const bob = x25519GenerateKeyPair();

// ECDH shared secret (symmetric)
const secret = x25519SharedSecret(alice.privateKey, bob.publicKey);

// Derive AES-256 key with domain separation
const aesKey = x25519DeriveKey(secret, 'my-app-encryption');
```

#### secp256k1 (Bitcoin/Ethereum compatible)

```javascript
import {
  secp256k1GenerateKeyPair,
  secp256k1SharedSecret,
  secp256k1DeriveKey,
  secp256k1Sign,
  secp256k1Verify,
} from 'flatc-wasm';

const kp = secp256k1GenerateKeyPair();

// ECDH
const secret = secp256k1SharedSecret(kp.privateKey, peerPublicKey);
const aesKey = secp256k1DeriveKey(secret, 'context');

// ECDSA sign/verify (DER-encoded signatures)
const sig = secp256k1Sign(kp.privateKey, message);
const valid = secp256k1Verify(kp.publicKey, message, sig);
```

#### P-256 / P-384 (NIST, Web Crypto)

P-256 and P-384 operations use the Web Crypto API (`crypto.subtle`) for FIPS-grade implementations. All functions are async.

```javascript
import {
  p256GenerateKeyPairAsync, p256SharedSecretAsync,
  p256DeriveKey, p256SignAsync, p256VerifyAsync,
  p384GenerateKeyPairAsync, p384SharedSecretAsync,
  p384DeriveKey, p384SignAsync, p384VerifyAsync,
} from 'flatc-wasm';

// P-256 ECDH + ECDSA
const alice = await p256GenerateKeyPairAsync();
// privateKey: PKCS8-encoded, publicKey: 65 bytes (uncompressed)

const secret = await p256SharedSecretAsync(alice.privateKey, bob.publicKey);
const aesKey = p256DeriveKey(secret, 'context');  // sync (uses WASM HKDF)

const sig = await p256SignAsync(alice.privateKey, message);
const valid = await p256VerifyAsync(alice.publicKey, message, sig);

// P-384 has the same API shape
const kp384 = await p384GenerateKeyPairAsync();
// privateKey: PKCS8-encoded, publicKey: 97 bytes (uncompressed)
```

#### Ed25519 Signatures

```javascript
import { ed25519GenerateKeyPair, ed25519Sign, ed25519Verify } from 'flatc-wasm';

const kp = ed25519GenerateKeyPair();
const sig = ed25519Sign(kp.privateKey, message);   // 64-byte signature
const valid = ed25519Verify(kp.publicKey, message, sig);
```

#### Nonce Generation & Derivation

```javascript
import { generateNonceStart, deriveNonce, NONCE_SIZE } from 'flatc-wasm';

// Random 12-byte nonce via CSPRNG
const nonce = generateNonceStart();

// Deterministic 96-bit big-endian addition
const derived = deriveNonce(nonce, 42);       // number
const derived2 = deriveNonce(nonce, 42n);     // BigInt supported
```

#### EncryptionContext (ECIES)

```javascript
import { EncryptionContext, encryptionHeaderFromJSON } from 'flatc-wasm';

// === Symmetric mode ===
const ctx = new EncryptionContext(key);             // Uint8Array
const ctx2 = new EncryptionContext('ab'.repeat(32)); // hex string
const ctx3 = EncryptionContext.fromHex(hexKey);

// === ECIES mode (sender) ===
const encCtx = EncryptionContext.forEncryption(recipientPubKey, {
  algorithm: 'x25519',  // or 'secp256k1'
  context: 'app-v1',    // HKDF domain separation
  nonceStart: customNonce, // optional (auto-generated if omitted)
});

// Encrypt fields
encCtx.encryptScalar(buffer, offset, length, fieldId, recordIndex);

// Get header for recipient
const header = encCtx.getHeader();
const headerJSON = encCtx.getHeaderJSON();

// === ECIES mode (recipient) ===
const decCtx = EncryptionContext.forDecryption(
  myPrivateKey,
  encryptionHeaderFromJSON(headerJSON),
  'app-v1'
);
decCtx.decryptScalar(buffer, offset, length, fieldId, recordIndex);

// Context methods
ctx.isValid();                          // boolean
ctx.getKey();                           // Uint8Array (copy)
ctx.getNonceStart();                    // Uint8Array | null
ctx.getRecordIndex();                   // number
ctx.setRecordIndex(n);
ctx.nextRecordIndex();                  // ++recordIndex
ctx.deriveFieldKey(fieldId, recordIndex);   // Uint8Array(32)
ctx.deriveFieldNonce(fieldId, recordIndex); // Uint8Array(12)
ctx.getEphemeralPublicKey();            // Uint8Array (ECIES only)
ctx.getAlgorithm();                     // string (ECIES only)
ctx.getContext();                       // string | null
```

#### Header Utilities

```javascript
import {
  createEncryptionHeader,
  computeKeyId,
  encryptionHeaderToJSON,
  encryptionHeaderFromJSON,
} from 'flatc-wasm';

// Create header manually
const header = createEncryptionHeader({
  algorithm: 'x25519',
  senderPublicKey: ephemeralPubKey,
  recipientKeyId: computeKeyId(recipientPubKey),  // first 8 bytes of SHA-256
  nonceStart: nonce,
  context: 'app-v1',
});

// JSON round-trip
const json = encryptionHeaderToJSON(header);
const restored = encryptionHeaderFromJSON(json);
```

---

## Embedded Language Runtimes

flatc-wasm ships with the complete FlatBuffers runtime library source code for 11 languages, Brotli-compressed and embedded directly in the WASM binary. This allows you to retrieve the runtime files needed for any target language without network access or separate package installation.

### Overview

When you generate code with `flatc`, the output files depend on a language-specific runtime library (e.g., `flatbuffers` Python package, `flatbuffers` npm package, etc.). The embedded runtimes bundle all of these into the WASM module itself:

- **Brotli-compressed** at build time (quality 11) for minimal binary size overhead (~264 KB compressed for all 11 languages)
- **Decompressed on demand** inside the WASM module — no JavaScript decompression libraries needed
- **Two retrieval formats**: JSON file map or ZIP archive

### Retrieving Runtimes

#### Using FlatcRunner (Recommended)

```javascript
import { FlatcRunner } from 'flatc-wasm';

const flatc = await FlatcRunner.init();

// List available runtimes
const languages = flatc.listEmbeddedRuntimes();
console.log(languages);
// ["python", "ts", "go", "java", "kotlin", "swift", "dart", "php", "csharp", "cpp", "rust"]

// Get runtime as JSON file map
const pythonFiles = flatc.getEmbeddedRuntime('python');
// { "flatbuffers/__init__.py": "...", "flatbuffers/builder.py": "...", ... }

for (const [path, content] of Object.entries(pythonFiles)) {
  console.log(`  ${path} (${content.length} bytes)`);
}

// Get runtime as a downloadable ZIP archive
const zipData = flatc.getEmbeddedRuntimeZip('go');
// Uint8Array containing a valid ZIP file

// Save to disk (Node.js)
import { writeFileSync } from 'fs';
writeFileSync('go-runtime.zip', zipData);

// Or trigger browser download
const blob = new Blob([zipData], { type: 'application/zip' });
const url = URL.createObjectURL(blob);
const a = document.createElement('a');
a.href = url;
a.download = 'flatbuffers-go-runtime.zip';
a.click();
```

#### Language Aliases

The FlatcRunner accepts common aliases in addition to canonical language names:

| Alias | Resolves To |
|-------|-------------|
| `typescript` | `ts` |
| `javascript`, `js` | `ts` |
| `c++` | `cpp` |
| `c#`, `cs` | `csharp` |

```javascript
// All of these return the same runtime
flatc.getEmbeddedRuntime('typescript');
flatc.getEmbeddedRuntime('ts');
flatc.getEmbeddedRuntime('js');
```

### Low-Level Runtime API

For direct WASM module access:

| Function | Signature | Description |
|----------|-----------|-------------|
| `_wasm_list_embedded_runtimes(outSize)` | `(i32) -> i32` | Returns pointer to JSON array of language names |
| `_wasm_get_embedded_runtime_json(lang, outSize)` | `(i32, i32) -> i32` | Decompress and return as JSON file map |
| `_wasm_get_embedded_runtime_zip(lang, outSize)` | `(i32, i32) -> i32` | Decompress, build ZIP archive, return pointer |
| `_wasm_get_embedded_runtime_info(lang, fileCount, rawSize, compressedSize)` | `(i32, i32, i32, i32) -> i32` | Get metadata (returns 1 if found, 0 if not) |

```javascript
const flatc = await createFlatcWasm();
const encoder = new TextEncoder();
const decoder = new TextDecoder();

// List available runtimes
const outSizePtr = flatc._malloc(4);
const listPtr = flatc._wasm_list_embedded_runtimes(outSizePtr);
const listLen = flatc.getValue(outSizePtr, 'i32');
const languages = JSON.parse(decoder.decode(
  flatc.HEAPU8.slice(listPtr, listPtr + listLen)
));
console.log('Available:', languages);

// Get Python runtime as JSON
const langBytes = encoder.encode('python\0');
const langPtr = flatc._malloc(langBytes.length);
flatc.HEAPU8.set(langBytes, langPtr);

const jsonPtr = flatc._wasm_get_embedded_runtime_json(langPtr, outSizePtr);
const jsonLen = flatc.getValue(outSizePtr, 'i32');
const files = JSON.parse(decoder.decode(
  flatc.HEAPU8.slice(jsonPtr, jsonPtr + jsonLen)
));

console.log('Python runtime files:', Object.keys(files));

// Get Go runtime as ZIP
const goBytes = encoder.encode('go\0');
const goPtr = flatc._malloc(goBytes.length);
flatc.HEAPU8.set(goBytes, goPtr);

const zipPtr = flatc._wasm_get_embedded_runtime_zip(goPtr, outSizePtr);
const zipLen = flatc.getValue(outSizePtr, 'i32');
const zipData = flatc.HEAPU8.slice(zipPtr, zipPtr + zipLen);

flatc._free(langPtr);
flatc._free(goPtr);
flatc._free(outSizePtr);
```

### Embedded Runtime Languages

| Language | Runtime Source | Description |
|----------|--------------|-------------|
| `python` | `python/flatbuffers/` | FlatBuffers Python package |
| `ts` | `ts/` | TypeScript runtime |
| `go` | `go/` | Go runtime package |
| `java` | `java/.../com/google/flatbuffers/` | Java runtime classes |
| `kotlin` | `kotlin/.../src/` | Kotlin Multiplatform runtime |
| `swift` | `swift/Sources/` | Swift runtime |
| `dart` | `dart/lib/` | Dart runtime package |
| `php` | `php/` | PHP runtime |
| `csharp` | `net/FlatBuffers/` | C# (.NET) runtime |
| `cpp` | `include/flatbuffers/` | C++ headers (runtime only, no compiler headers) |
| `rust` | `rust/flatbuffers/src/` | Rust crate source |

### Build-Time Generation

The embedded runtime data is generated at build time by a Node.js script:

```bash
node scripts/generate_embedded_runtimes.mjs <flatbuffers-repo-path> <output-header>
```

This script:

1. Reads runtime source files for each language from the FlatBuffers repository
2. Creates a JSON map of `{ "relative/path": "file-content" }` per language
3. Brotli-compresses each JSON blob at quality 11 (maximum compression)
4. Emits a C header (`src/embedded_runtimes_data.h`) with static byte arrays

The header is then compiled into the WASM binary. At runtime, Brotli decompression happens inside the WASM module using the [Brotli](https://github.com/google/brotli) C library (fetched via CMake FetchContent).

---

## Plugin Architecture

The flatc-wasm package supports an extensible plugin architecture for custom code generators and transformations.

### Code Generator Plugins

Create custom code generators that extend the standard flatc output:

```javascript
import { FlatcRunner } from 'flatc-wasm';
import { parseSchema, generateCppHeader, generateTypeScript } from 'flatc-wasm/aligned-codegen';

// Custom plugin that adds encryption metadata
class EncryptionPlugin {
  constructor(options = {}) {
    this.encryptedFields = options.encryptedFields || [];
  }

  transform(schema, generatedCode) {
    // Add encryption annotations to generated code
    const parsed = parseSchema(schema);
    // ... custom transformation logic
    return generatedCode;
  }
}

// Register and use plugin
const flatc = await FlatcRunner.init();
const plugin = new EncryptionPlugin({
  encryptedFields: ['ssn', 'credit_card']
});

const code = flatc.generateCode(schema, 'ts');
const transformedCode = plugin.transform(schema, code);
```

### Schema Transformation Plugins

Transform schemas before code generation:

```javascript
// Plugin that converts tables to aligned structs
function tableToStructPlugin(schema, options = {}) {
  const parsed = parseSchema(schema, options);

  // Filter tables that can be converted to aligned structs
  const alignableTypes = parsed.tables.filter(table => {
    return table.fields.every(field => {
      // Check if field type is fixed-size
      return field.size !== undefined && field.size > 0;
    });
  });

  return {
    ...parsed,
    alignableTypes,
    canAlign: alignableTypes.length > 0,
  };
}
```

### Available Extension Points

| Extension Point | Description |
|-----------------|-------------|
| `parseSchema()` | Parse FlatBuffers schema to AST |
| `computeLayout()` | Calculate memory layout for types |
| `generateCppHeader()` | Generate C++ header from parsed schema |
| `generateTypeScript()` | Generate TypeScript module from parsed schema |
| `generateJavaScript()` | Generate JavaScript module from parsed schema |
| `generateAlignedCode()` | Generate all languages at once |

### Custom Language Generator Example

```javascript
import { parseSchema, computeLayout } from 'flatc-wasm/aligned-codegen';

function generateRustAligned(schemaContent, options = {}) {
  const schema = parseSchema(schemaContent, options);
  let code = '// Auto-generated Rust aligned types\n\n';

  for (const structDef of schema.structs) {
    const layout = computeLayout(structDef);
    code += `#[repr(C)]\n`;
    code += `pub struct ${structDef.name} {\n`;

    for (const field of layout.fields) {
      const rustType = toRustType(field);
      code += `    pub ${field.name}: ${rustType},\n`;
    }

    code += `}\n\n`;
  }

  return code;
}

function toRustType(field) {
  const typeMap = {
    'int32': 'i32',
    'uint32': 'u32',
    'float': 'f32',
    'double': 'f64',
    // ... add more mappings
  };
  return typeMap[field.type] || field.type;
}
```

---

## Performance Tips

1. **Reuse schemas**: Add schemas once and reuse them for multiple conversions
2. **Use streaming for large data**: The stream API avoids multiple memory copies
3. **Pre-allocate output buffer**: Call `_wasm_reserve_output(size)` for known output sizes
4. **Batch operations**: The WASM module has startup overhead; batch multiple conversions
5. **Use binary protocol**: For high-throughput scenarios, use the length-prefixed binary TCP protocol

---

## License

Apache-2.0

This package a fork of the [FlatBuffers](https://github.com/google/flatbuffers) project by Google.
