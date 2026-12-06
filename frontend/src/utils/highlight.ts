import { escapeHtml } from './escape';

export type SyntaxTokenType =
  | 'comment'
  | 'string'
  | 'number'
  | 'keyword'
  | 'fn'
  | 'type'
  | 'op'
  | 'punct'
  | 'meta';

const MAX_HIGHLIGHT_CHARS = 32000;

const CODE_REGEX = new RegExp(
  [
    /\/\/[^\n]*|\/\*[\s\S]*?\*\/|#[^\n]*/.source,
    /"""[\s\S]*?"""|'''[\s\S]*?'''|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`/.source,
    /\b(?:0x[0-9a-fA-F]+|0b[01]+|\d+(?:\.\d+)?)\b/.source,
    /\b(?:async|await|break|case|catch|class|const|continue|def|default|delete|do|elif|else|enum|except|export|extends|false|finally|fn|for|from|func|function|if|impl|import|in|interface|is|lambda|let|match|mut|new|none|None|null|or|and|not|package|pass|private|pub|public|raise|return|select|self|static|struct|switch|this|throw|true|True|False|try|type|typeof|undefined|use|using|var|void|while|with|yield)\b/.source,
    /\b(?:Array|Boolean|Dict|Error|List|Map|Number|Object|Optional|Promise|Record|Set|String|Tuple|Union|any|bool|f64|float|i32|i64|int|number|str|string|u32|u64|unknown|usize|vec|Vec)\b/.source,
    /\b([A-Za-z_][A-Za-z0-9_]*)(?=\s*\()/.source,
    /==|!=|<=|>=|=>|->|&&|\|\||[=+\-*/%<>!&|^~?:]/.source,
    /[{}[\]();,.]/.source,
  ]
    .map((p) => `(${p})`)
    .join('|'),
  'g'
);

const TOKEN_GROUPS: ReadonlyArray<SyntaxTokenType> = [
  'comment',
  'string',
  'number',
  'keyword',
  'type',
  'fn',
  'op',
  'punct',
];

const CSS_REGEX = new RegExp(
  [
    /\/\*[\s\S]*?\*\//.source,
    /"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'/.source,
    /#[0-9a-fA-F]{3,8}\b|-?\d+(?:\.\d+)?(?:px|rem|em|dvh|vh|vw|%|ms|s|deg)?\b/.source,
    /@[a-zA-Z-]+|![a-zA-Z]+/.source,
    /--[a-zA-Z0-9_-]+/.source,
    /\b[a-zA-Z-]+(?=\s*:)/.source,
    /[{}:;,()]/.source,
  ]
    .map((p) => `(${p})`)
    .join('|'),
  'g'
);

const CSS_GROUPS: ReadonlyArray<SyntaxTokenType> = [
  'comment',
  'string',
  'number',
  'keyword',
  'meta',
  'fn',
  'punct',
];

const HTML_REGEX = new RegExp(
  [
    /<!--[\s\S]*?-->/.source,
    /"(?:\\.|[^"])*"|'(?:\\.|[^'])*'/.source,
    /<\/?[A-Za-z][A-Za-z0-9:-]*/.source,
    /\/?>/.source,
    /\b[A-Za-z_:][A-Za-z0-9_.:-]*(?==)/.source,
  ]
    .map((p) => `(${p})`)
    .join('|'),
  'g'
);

const HTML_GROUPS: ReadonlyArray<SyntaxTokenType> = ['comment', 'string', 'keyword', 'punct', 'type'];

const DIFF_LANGS = new Set(['diff', 'patch']);
const CSS_LANGS = new Set(['css', 'scss', 'less']);
const HTML_LANGS = new Set(['html', 'htm', 'xml', 'svg']);

function highlightWithPattern(
  code: string,
  regex: RegExp,
  groups: ReadonlyArray<SyntaxTokenType>
): string {
  let out = '';
  let lastIdx = 0;
  regex.lastIndex = 0;
  let match: RegExpExecArray | null;

  while ((match = regex.exec(code)) !== null) {
    if (match.index > lastIdx) {
      out += escapeHtml(code.slice(lastIdx, match.index));
    }
    let tok: SyntaxTokenType | null = null;
    for (let i = 0; i < groups.length; i++) {
      if (match[i + 1] !== undefined) {
        tok = groups[i];
        break;
      }
    }
    const rawSeg = match[0];
    if (tok) {
      out += `<span class="tok-${tok}">${escapeHtml(rawSeg)}</span>`;
    } else {
      out += escapeHtml(rawSeg);
    }
    lastIdx = match.index + rawSeg.length;
    if (rawSeg.length === 0) {
      regex.lastIndex++;
    }
  }

  if (lastIdx < code.length) {
    out += escapeHtml(code.slice(lastIdx));
  }
  return out;
}

function highlightDiff(code: string): string {
  return code
    .split('\n')
    .map((line) => {
      const esc = escapeHtml(line);
      if (line.startsWith('+++') || line.startsWith('---') || line.startsWith('@@') || line.startsWith('diff ')) {
        return `<span class="tok-keyword">${esc}</span>`;
      }
      if (line.startsWith('+')) {
        return `<span class="tok-string">${esc}</span>`;
      }
      if (line.startsWith('-')) {
        return `<span class="tok-meta">${esc}</span>`;
      }
      return esc;
    })
    .join('\n');
}

export function normalizeLangLabel(rawLang: string): string {
  return String(rawLang || '')
    .trim()
    .toLowerCase();
}

export function highlightCode(code: string, rawLang = ''): string {
  const src = String(code || '');
  if (!src) return '';
  if (src.length > MAX_HIGHLIGHT_CHARS) {
    return escapeHtml(src);
  }
  const lang = normalizeLangLabel(rawLang);
  if (DIFF_LANGS.has(lang)) {
    return highlightDiff(src);
  }
  if (CSS_LANGS.has(lang)) {
    return highlightWithPattern(src, CSS_REGEX, CSS_GROUPS);
  }
  if (HTML_LANGS.has(lang)) {
    return highlightWithPattern(src, HTML_REGEX, HTML_GROUPS);
  }
  return highlightWithPattern(src, CODE_REGEX, TOKEN_GROUPS);
}
