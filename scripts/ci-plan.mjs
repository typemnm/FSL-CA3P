import { readdir } from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';

export async function testFiles(directory) {
  let entries;
  try { entries = await readdir(directory, { withFileTypes: true }); }
  catch (error) { if (error.code === 'ENOENT') return []; throw error; }
  const found = [];
  for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (entry.isSymbolicLink() || ['node_modules', '.git', '.runtime', '.venv'].includes(entry.name)) continue;
    const file = join(directory, entry.name);
    if (entry.isDirectory()) found.push(...await testFiles(file));
    else if (/\.test\.(?:mjs|cjs|js)$/.test(entry.name)) found.push(file);
  }
  return found;
}

/** Test directories that belong to the repository itself rather than to a module. */
const UNOWNED_TEST_DIRECTORIES = new Set(['scripts/tests']);

/**
 * A module that is in the tree but not in the manifest would silently drop out of
 * the integration gate, so report its tests instead of ignoring them.
 */
export async function unregisteredTests({ root, manifest }) {
  const owned = manifest.modules.map(module => module.path);
  const found = [];
  const walk = async (directory, depth) => {
    let entries;
    try { entries = await readdir(directory, { withFileTypes: true }); }
    catch (error) { if (error.code === 'ENOENT') return; throw error; }
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.isSymbolicLink()
        || ['node_modules', '.git', '.runtime', '.venv', 'reports', '__pycache__', '.pytest_cache'].includes(entry.name)) continue;
      const path = join(directory, entry.name);
      const name = relative(root, path).split('\\').join('/');
      if (owned.some(module => name === module || name.startsWith(`${module}/`))) continue;
      if (['test', 'tests'].includes(entry.name)) {
        if (!UNOWNED_TEST_DIRECTORIES.has(name) && (await testFiles(path)).length) found.push(name);
        continue;
      }
      if (depth < 4) await walk(path, depth + 1);
    }
  };
  await walk(root, 0);
  return found.sort().map(name =>
    `Tests live outside every registered module: ${name}. Add its module to integration-manifest.json.`);
}

/** A test has exactly one reporting owner, even when it exercises other modules. */
export async function createSuitePlan({ root, manifest, nodeOnly = false, selection = null,
  nodeExecutable = process.execPath, pythonExecutable = process.env.CASPER_DB_PYTHON || 'python3',
  reportPythonExecutable = process.env.CA3P_REPORT_PYTHON || pythonExecutable }) {
  const active = manifest.modules.filter(item => item.status === 'active');
  const byId = new Map(active.map(item => [item.id, item]));
  const discovered = new Map();
  const problems = [...await unregisteredTests({ root, manifest })];
  for (const module of active.filter(item => item.id !== 'casper-db')) {
    const directories = [resolve(root, module.path, 'test'), resolve(root, module.path, 'tests'),
      ...(module.id === 'report' ? [resolve(root, module.path, 'capture/tests')] : [])];
    for (const file of (await Promise.all(directories.map(testFiles))).flat()) {
      const name = relative(root, file).split('\\').join('/');
      if (discovered.has(name)) problems.push(`Test belongs to multiple modules: ${name}`);
      else discovered.set(name, { file, owner: module.id });
    }
  }
  const assigned = new Map();
  for (const [id, files] of Object.entries(manifest.ci?.suiteAssignments ?? {})) {
    if (!byId.has(id) || id === 'casper-db') {
      problems.push(`Suite assignment names an unknown or Python-only active module: ${id}`);
      continue;
    }
    if (!Array.isArray(files) || files.length === 0) {
      problems.push(`Suite assignment for ${id} must list discovered test files.`);
      continue;
    }
    for (const name of files) {
      if (typeof name !== 'string' || !discovered.has(name)) {
        problems.push(`Suite assignment for ${id} references an undiscovered test: ${String(name)}`);
      } else if (assigned.has(name)) {
        problems.push(`Test is assigned more than once: ${name}`);
      } else assigned.set(name, id);
    }
  }
  const suites = [];
  for (const module of active.filter(item => item.id !== 'casper-db')) {
    const files = [...discovered.entries()].filter(([name, entry]) =>
      (assigned.get(name) ?? entry.owner) === module.id).map(([, entry]) => entry.file);
    if (files.length === 0) problems.push(`Active module has no test suite: ${module.id}`);
    else if (!selection || selection.includes(module.id)) suites.push({
      id: module.id, moduleId: module.id, resultFormat: 'tap',
      cwd: resolve(root, module.path), command: nodeExecutable,
      args: ['--test', '--test-reporter=tap', ...files],
    });
  }
  const scriptTests = await testFiles(resolve(root, 'scripts/tests'));
  if (scriptTests.length && !selection) suites.push({ id: 'ci-tools', resultFormat: 'tap', cwd: root, command: nodeExecutable,
    args: ['--test', '--test-reporter=tap', ...scriptTests] });
  if (!nodeOnly && (!selection || selection.includes('casper-db')) && byId.has('casper-db')) {
    const resultFile = resolve(root, 'reports/ci/casper-db.xml');
    suites.push({ id: 'casper-db', moduleId: 'casper-db', resultFormat: 'junit', resultFile,
      cwd: resolve(root, 'casper-db'), command: pythonExecutable,
      args: ['-m', 'pytest', `--junitxml=${resultFile}`] });
  }
  if (!nodeOnly && (!selection || selection.includes('report')) && byId.has('report')) {
    const resultFile = resolve(root, 'reports/ci/report-python.xml');
    suites.push({ id: 'report-python', moduleId: 'report', resultFormat: 'junit', resultFile,
      cwd: resolve(root, byId.get('report').path, 'py'), command: reportPythonExecutable,
      args: ['-m', 'pytest', `--junitxml=${resultFile}`] });
  }
  if (selection) for (const id of selection) {
    if (!byId.has(id)) problems.push(`Selected module is not active: ${id}`);
    else if (nodeOnly && id === 'casper-db') problems.push('casper-db requires Python; omit --node-only.');
    else if (!suites.some(suite => suite.id === id)) problems.push(`Selected module has no discovered test suite: ${id}`);
  }
  return { suites, problems, activeIds: active.map(item => item.id) };
}

/** A mixed-language module is covered only when every one of its suites ran. */
export function completeSuiteCoverage({ activeIds, suites, jobs }) {
  return activeIds.length > 0
    && activeIds.every(id => suites.some(suite => (suite.moduleId ?? suite.id) === id))
    && suites.every(suite => jobs.some(job => job.id === suite.id));
}
