// Same highlighter and the same four colors as the write-ups.
import Prism from 'prismjs';
import load from 'prismjs/components/index.js';

const names = {
  bash: 'bash', sh: 'bash', shell: 'bash', cmd: 'batch', bat: 'batch', powershell: 'powershell', python: 'python', sql: 'sql', php: 'php',
  html: 'markup', xml: 'markup', svg: 'markup', c: 'c', cpp: 'cpp', csharp: 'csharp', aspx: 'aspnet', java: 'java', jsp: 'markup', javascript: 'javascript', js: 'javascript',
  json: 'json', yaml: 'yaml', ini: 'ini', toml: 'toml', http: 'http', nginx: 'nginx', apache: 'apacheconf', dockerfile: 'docker', spl: 'splunk-spl', jinja: 'django', twig: 'twig', asm: 'nasm',
};
load.silent = true;
load([...new Set(Object.values(names))].filter((n) => n !== 'markup'));
const escape = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

export function highlight(code, lang) {
  const id = names[(lang ?? '').toLowerCase()];
  const grammar = id && Prism.languages[id];
  return { html: grammar ? Prism.highlight(code, grammar, id) : escape(code), name: grammar ? lang.toLowerCase() : '' };
}
