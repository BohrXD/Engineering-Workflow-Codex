// Private I11 adapter. The controller grants read access to a write-fenced
// independent copy and supplies its T008 baseline; stdin is controller JSON.
import {createHash} from 'node:crypto';
import {closeSync, fstatSync, lstatSync, openSync, readFileSync, realpathSync} from 'node:fs';
import {createRequire, isBuiltin} from 'node:module';
import path from 'node:path';
import {fileURLToPath, pathToFileURL} from 'node:url';

const require = createRequire(import.meta.url);
const deps = process.env.EW_DEPS || fileURLToPath(new URL('../../deps/', import.meta.url));
const lock = JSON.parse(readFileSync(new URL('../release/core.lock.json', import.meta.url)));
const maxInput = 4 * 1024 * 1024;
const sourceExtension = /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/iu;
const sha = value => createHash('sha256').update(value).digest('hex');
const fileId = name => 'f.' + sha(name);
const decoder = new TextDecoder('utf-8', {fatal:true});
const exoticRequires = ['require.resolve', 'module.require'];
const knownErrors = new Set(['SCOPE', 'INCOMPATIBLE', 'IDENTITY', 'STALE', 'CONFLICT']);

function requireThat(condition, reason) {
  if (!condition) throw new Error(reason);
}

function verifiedRoot(root) {
  requireThat(typeof root === 'string' && path.isAbsolute(root), 'SCOPE');
  const normalized = path.normalize(root);
  requireThat(!normalized.startsWith('\\\\') && !root.split(/[\\/]/u).includes('..'), 'SCOPE');
  requireThat(lstatSync(normalized).isDirectory() &&
    path.relative(normalized, realpathSync.native(normalized)) === '', 'IDENTITY');
  return normalized;
}

function verifiedText(root, file) {
  const filename = path.join(root, file.path);
  let stat, real;
  try {
    stat = lstatSync(filename, {bigint:true});
    real = realpathSync.native(filename);
  } catch (error) {
    if (['ENOENT', 'ENOTDIR'].includes(error.code)) throw new Error('STALE');
    throw error;
  }
  requireThat(stat.isFile() && stat.nlink === 1n &&
    path.relative(filename, real) === '', 'IDENTITY');
  const fd = openSync(filename, 'r');
  try {
    const opened = fstatSync(fd, {bigint:true});
    requireThat(opened.dev === stat.dev && opened.ino === stat.ino &&
      opened.size === BigInt(file.bytes) && opened.mtimeNs === stat.mtimeNs, 'STALE');
    const raw = readFileSync(fd);
    requireThat(raw.length === file.bytes && sha(raw) === file.digest, 'STALE');
    try { return decoder.decode(raw); }
    catch { return null; }
  } finally {
    closeSync(fd);
  }
}

async function loadAnalyzer() {
  requireThat(path.isAbsolute(deps), 'UNAVAILABLE');
  const modules = path.join(deps, 'js', 'node_modules');
  const cruiser = path.join(modules, 'dependency-cruiser');
  const tsDir = path.join(modules, 'typescript');
  requireThat(require(path.join(cruiser, 'package.json')).version === lock.direct['dependency-cruiser'] &&
    require(path.join(tsDir, 'package.json')).version === lock.direct.typescript, 'UNAVAILABLE');
  const fromCruiser = relative => import(pathToFileURL(path.join(cruiser, relative)).href);
  const [{default: extract}, {default: facade}] = await Promise.all([
    fromCruiser('src/extract/tsc/extract-typescript-deps.mjs'),
    fromCruiser('src/utl/typescript-facade.mjs'),
  ]);
  const ts = require(path.join(tsDir, 'lib', 'typescript.js'));
  requireThat(facade.version === ts.version && ts.version === lock.direct.typescript &&
    typeof extract === 'function', 'UNAVAILABLE');
  return {ts, extract};
}

function configuration(ts, root, files, configFile) {
  const defaults = {allowJs:true, resolveJsonModule:true, moduleResolution:ts.ModuleResolutionKind.Node10};
  if (!configFile) return {options:defaults, partial:false};
  const value = files.get(configFile);
  if (value == null) return {options:defaults, partial:true};
  const parsed = ts.parseConfigFileTextToJson(configFile, value);
  const config = parsed.config;
  if (parsed.error || !config || typeof config !== 'object' || Array.isArray(config) ||
    config.extends !== undefined || config.references !== undefined) {
    return {options:defaults, partial:true};
  }
  const base = path.dirname(path.join(root, configFile));
  const {options, errors} = ts.convertCompilerOptionsFromJson(config.compilerOptions ?? {}, base);
  return {options:{...defaults, ...options, pathsBasePath:base}, partial:errors.length > 0};
}

function moduleResolver(ts, root, allFiles, texts, compilerOptions) {
  function relative(filename) {
    const result = path.relative(root, filename);
    if (result === '..' || result.startsWith('..' + path.sep) || path.isAbsolute(result)) return null;
    return result.split(path.sep).join('/');
  }
  // TypeScript can probe any module or package path. Its host only sees the
  // snapshot and preverified JSON bytes, so those probes never hit the disk.
  const host = {
    fileExists: filename => allFiles.has(relative(filename)),
    readFile: filename => texts.get(relative(filename)) ?? undefined,
    getCurrentDirectory: () => root,
  };
  const cache = ts.createModuleResolutionCache(root, filename => filename, compilerOptions);
  return (dependency, importer) => {
    const specifier = dependency.module;
    if (typeof specifier !== 'string' || !specifier || /[\\:\u0000-\u001f]/u.test(specifier) ||
      specifier.startsWith('/')) return null;
    const mode = dependency.moduleSystem === 'cjs' ? ts.ModuleKind.CommonJS : ts.ModuleKind.ESNext;
    if (dependency.dependencyTypes?.includes('triple-slash-file-reference')) {
      const candidate = relative(path.resolve(root, path.dirname(importer), specifier));
      return allFiles.has(candidate) ? candidate : null;
    }
    const {resolvedModule} = ts.resolveModuleName(
      specifier, path.join(root, importer), compilerOptions, host, cache, undefined, mode,
    );
    return resolvedModule && relative(resolvedModule.resolvedFileName);
  };
}

function unwrap(ts, node) {
  while (node && (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) ||
    ts.isNonNullExpression(node) || ts.isSatisfiesExpression(node))) {
    node = node.expression;
  }
  return node;
}

function loaderSystem(ts, expression) {
  const node = unwrap(ts, expression);
  if (node.kind === ts.SyntaxKind.ImportKeyword) return 'es6';
  if (ts.isIdentifier(node)) {
    if (node.text === 'require') return 'cjs';
    if (node.text === 'define' || node.text === 'createRequire') return 'unknown';
    return undefined;
  }
  if (!(ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node))) return undefined;

  const receiver = unwrap(ts, node.expression);
  if (!ts.isIdentifier(receiver) || !['module', 'require'].includes(receiver.text)) return undefined;
  const property = ts.isPropertyAccessExpression(node) ? node.name : unwrap(ts, node.argumentExpression);
  if (!property || !(ts.isPropertyAccessExpression(node) || ts.isStringLiteralLike(property))) {
    // A computed property on a loader receiver can select a loader at runtime.
    return 'unknown';
  }
  if ((receiver.text === 'module' && property.text === 'require') ||
    (receiver.text === 'require' && property.text === 'resolve')) return 'cjs';
  if (receiver.text === 'require' && property.text === 'config') return 'unknown';
  return undefined;
}

function inspectLoaders(ts, ast) {
  let unknown = false;
  const literals = [];
  function visit(node) {
    if (ts.isIdentifier(node) && node.text === 'createRequire') unknown = true;
    if (ts.isCallExpression(node)) {
      const system = loaderSystem(ts, node.expression);
      if (system) {
        const first = unwrap(ts, node.arguments[0]);
        if (system === 'unknown' || !first || !ts.isStringLiteralLike(first)) unknown = true;
        else literals.push({module:first.text, moduleSystem:system});
      }
    }
    // Once a loader is stored under another name outside its normal call
    // syntax, this scan cannot prove which calls eventually use that alias.
    const value = ts.isVariableDeclaration(node) ? node.initializer
      : ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
        ? node.right : undefined;
    if (value && loaderSystem(ts, value)) unknown = true;
    ts.forEachChild(node, visit);
  }
  visit(ast);
  return {unknown, literals};
}

export async function scanImports(root, baseline, options = {}) {
  root = verifiedRoot(root);
  requireThat(options && typeof options === 'object' && !Array.isArray(options) &&
    Object.keys(options).every(key => key === 'tsconfig'), 'SCOPE');
  const {validateChecked} = await import('./schema.mjs');
  requireThat(baseline && typeof baseline === 'object' && !Array.isArray(baseline), 'INCOMPATIBLE');
  const baselineBytes = Buffer.from(JSON.stringify(baseline));
  validateChecked(baselineBytes, sha(baselineBytes), 'Baseline');
  const allFiles = new Map(baseline.files.map(file => [file.path, file]));
  requireThat(new Set(baseline.files.map(file => file.path.toUpperCase())).size ===
    baseline.files.length, 'CONFLICT');
  const sources = baseline.files.filter(file => sourceExtension.test(file.path));
  if (!sources.length) return {edges:[], unresolved:[], coverage:'NA'};
  const configFile = options.tsconfig ?? (allFiles.has('tsconfig.json') ? 'tsconfig.json' : null);
  requireThat(configFile === null || (typeof configFile === 'string' &&
    allFiles.has(configFile) && /\.json$/iu.test(configFile)), 'SCOPE');

  const {ts, extract} = await loadAnalyzer();
  const texts = new Map();
  for (const file of baseline.files) {
    if (file.path === configFile || /(?:^|\/)package\.json$/iu.test(file.path)) {
      texts.set(file.path, verifiedText(root, file));
    }
  }
  const config = configuration(ts, root, texts, configFile);
  const resolve = moduleResolver(ts, root, allFiles, texts, config.options);
  const edges = new Map();
  const unresolved = new Set();
  for (const file of sources) {
    const source = verifiedText(root, file);
    const to = fileId(file.path);
    if (source === null) {
      unresolved.add(to);
      continue;
    }
    const ast = ts.createSourceFile(file.path, source, ts.ScriptTarget.Latest, true);
    if (ast.parseDiagnostics.length) {
      unresolved.add(to);
      continue;
    }
    const loaders = inspectLoaders(ts, ast);
    if (config.partial || loaders.unknown) unresolved.add(to);

    // Use the locked dependency-cruiser extractor on the verified in-memory
    // source. Its CLI and filesystem resolver may consult project config.
    const dependencies = extract(ast, exoticRequires, true, true, true);
    for (const dependency of dependencies.concat(loaders.literals)) {
      if (typeof dependency.module === 'string' && isBuiltin(dependency.module)) continue;
      const target = resolve(dependency, file.path);
      if (!target) {
        unresolved.add(to);
        continue;
      }
      const from = fileId(target);
      edges.set(from + '/' + to, {
        from, to, kind:'STATIC', evidenceRef:file.identityRef,
        consumer:to, condition:'SOURCE_CHANGED',
      });
    }
  }
  return {
    edges:[...edges.keys()].sort().map(key => edges.get(key)),
    unresolved:[...unresolved].sort(),
    coverage:unresolved.size ? 'PARTIAL' : 'COMPLETE',
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const chunks = [];
    let length = 0;
    for await (const chunk of process.stdin) {
      length += chunk.length;
      requireThat(length <= maxInput, 'SCOPE');
      chunks.push(chunk);
    }
    const {root, baseline, options} = JSON.parse(decoder.decode(Buffer.concat(chunks)));
    process.stdout.write(JSON.stringify(await scanImports(root, baseline, options)));
  } catch (error) {
    const reason = error instanceof SyntaxError ? 'INCOMPATIBLE' : error.message;
    process.stderr.write(knownErrors.has(reason) ? reason : 'UNAVAILABLE');
    process.exitCode = knownErrors.has(reason) ? 2 : 4;
  }
}
