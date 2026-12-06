const fs = require('fs');
const path = require('path');
const { pathToFileURL } = require('url');

const IGNORED_DIR_NAMES = new Set([
  '.git',
  'node_modules',
  '.venv',
  'venv',
  '__pycache__',
  '.pytest_cache',
  '.codebuddy',
  '.attachments',
  '.snapshots',
  '.idea',
  '.vs'
]);

const ALLOWED_ENV_TEMPLATES = new Set(['.env.example', '.env.sample', '.env.template']);
const WIN_RESERVED_DEVICE_RE = /^(con|prn|aux|nul|com[1-9\u00b9\u00b2\u00b3]|lpt[1-9\u00b9\u00b2\u00b3])(\..*)?$/i;
const STRICT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

function isUncPath(p) {
  return /^[\\/]{2}/.test(String(p || ''));
}

function realpathNativeSafe(p) {
  if (typeof fs.realpathSync.native === 'function') {
    return fs.realpathSync.native(p);
  }
  return fs.realpathSync(p);
}

function normalizeForCompare(p) {
  const resolved = path.resolve(p);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isInsideRoot(realRoot, targetReal) {
  const normRoot = normalizeForCompare(realRoot).replace(/[\\/]+$/, '');
  const normTarget = normalizeForCompare(targetReal).replace(/[\\/]+$/, '');
  if (normTarget === normRoot) return true;
  return normTarget.startsWith(normRoot + path.sep);
}

function isBlockedSensitiveRelPath(relPath) {
  const norm = String(relPath || '')
    .replace(/\\/g, '/')
    .replace(/^\/+/, '');
  if (!norm) return false;
  const segments = norm.split('/');
  for (const seg of segments) {
    // Block NTFS Alternate Data Streams (`::$DATA`, `:stream`), control chars, and Windows trailing dots/spaces
    if (!seg || seg.includes(':') || /[\x00-\x1f\x7f]/.test(seg) || (process.platform === 'win32' && /[. ]$/.test(seg))) {
      return true;
    }
    const lower = seg.toLowerCase();
    if (WIN_RESERVED_DEVICE_RE.test(lower)) {
      return true;
    }
    if (
      lower === '.git' ||
      lower === '.codebuddy' ||
      lower === '.snapshots' ||
      lower === '.ssh' ||
      lower === '.attachments' ||
      lower === 'node_modules' ||
      lower === '.venv'
    ) {
      return true;
    }
  }
  const base = segments[segments.length - 1].toLowerCase();
  if ((base === '.env' || base.startsWith('.env.')) && !ALLOWED_ENV_TEMPLATES.has(base)) {
    return true;
  }
  if (
    base.endsWith('.pem') ||
    base.endsWith('.key') ||
    base.endsWith('.pfx') ||
    base.endsWith('.p12') ||
    base === 'id_rsa' ||
    base === 'id_ed25519' ||
    base === 'credentials.json'
  ) {
    return true;
  }
  return false;
}

/**
 * Resolve a user/model-supplied path strictly within workspaceDir, preventing traversal, UNC, symlink escape, and sensitive credential access.
 */
function resolveSafeWorkspacePath(workspaceDir, inputPath, { allowRoot = false, forWrite = false } = {}) {
  if (!workspaceDir || isUncPath(workspaceDir) || !fs.existsSync(workspaceDir)) {
    throw new Error('当前会话未绑定有效的工作区目录');
  }
  const realRoot = realpathNativeSafe(workspaceDir);

  let rawInput = String(inputPath || '.').trim();
  if (!rawInput) rawInput = '.';
  if (isUncPath(rawInput)) {
    throw new Error('安全沙箱已拦截远程 UNC 路径访问');
  }
  if (/[\x00-\x1f\x7f]/.test(rawInput)) {
    throw new Error('安全沙箱已拦截包含控制字符的非法路径');
  }
  // Reject NTFS ADS colons anywhere outside a valid Windows drive prefix `X:\`
  const colonIdx = rawInput.indexOf(':');
  if (colonIdx !== -1 && !(process.platform === 'win32' && /^[A-Za-z]:[\\/]/.test(rawInput) && rawInput.indexOf(':', 2) === -1)) {
    throw new Error('安全沙箱已拦截 NTFS 数据流或非法冒号路径访问');
  }

  let candidate;
  if (path.isAbsolute(rawInput)) {
    candidate = path.resolve(rawInput);
  } else {
    candidate = path.resolve(realRoot, rawInput);
  }

  if (!isInsideRoot(realRoot, candidate)) {
    throw new Error(`路径越界拦截：不允许访问工作区目录以外的路径 (${rawInput})`);
  }

  const relFromRoot = path.relative(realRoot, candidate);
  if (!allowRoot && (!relFromRoot || relFromRoot === '.')) {
    throw new Error('请指定工作区内的具体文件路径');
  }
  if (relFromRoot === '..' || relFromRoot.startsWith('..' + path.sep) || path.isAbsolute(relFromRoot)) {
    throw new Error(`路径越界拦截：(${rawInput})`);
  }
  if (isBlockedSensitiveRelPath(relFromRoot)) {
    throw new Error(`安全沙箱保护：禁止访问敏感凭据或受保护系统路径 (${relFromRoot.replace(/\\/g, '/')})`);
  }

  // Walk ancestor chain using lstatSync directly (catches dangling symlinks where existsSync returns false!)
  // Also canonicalize on-disk casing via realpathSync.native for existing paths & existing parent dirs on Windows.
  const parts = relFromRoot ? relFromRoot.split(path.sep) : [];
  let canonicalFullPath = realRoot;
  let hitNonExistent = false;
  for (let i = 0; i < parts.length; i++) {
    if (hitNonExistent) {
      canonicalFullPath = path.join(canonicalFullPath, parts[i]);
      continue;
    }
    const walk = path.join(canonicalFullPath, parts[i]);
    let lst = null;
    try {
      lst = fs.lstatSync(walk);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        if (!forWrite && i === parts.length - 1) {
          throw new Error(`文件或目录不存在: ${relFromRoot.replace(/\\/g, '/')}`);
        }
        hitNonExistent = true;
        canonicalFullPath = walk;
        continue;
      }
      throw err;
    }
    if (lst.isSymbolicLink()) {
      throw new Error(`安全沙箱拦截：禁止通过符号链接或目录联结读写文件 (${relFromRoot})`);
    }
    const realWalk = realpathNativeSafe(walk);
    if (!isInsideRoot(realRoot, realWalk)) {
      throw new Error(`安全沙箱拦截：目标真实路径超出工作区边界`);
    }
    canonicalFullPath = realWalk;
  }

  if (!isInsideRoot(realRoot, canonicalFullPath)) {
    throw new Error(`安全沙箱拦截：目标真实路径超出工作区边界`);
  }
  const canonicalRel = relFromRoot ? path.relative(realRoot, canonicalFullPath).replace(/\\/g, '/') : '.';

  return {
    realRoot,
    fullPath: canonicalFullPath,
    relPath: canonicalRel || '.'
  };
}

function isProbablyBinaryBuffer(buf) {
  if (!buf || !buf.length) return false;
  const checkLen = Math.min(buf.length, 4096);
  for (let i = 0; i < checkLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function formatByteSize(bytes) {
  if (bytes < 1024) return `${bytes}B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)}KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)}MB`;
}

// ==================== Tool Implementations ====================

function toolListWorkspaceFiles(workspaceDir, args = {}) {
  const subDir = String(args.sub_dir || '.').trim() || '.';
  const maxDepth = Math.max(1, Math.min(4, Number(args.max_depth) || 2));
  const { fullPath, relPath } = resolveSafeWorkspacePath(workspaceDir, subDir, { allowRoot: true });
  const stat = fs.statSync(fullPath);
  if (!stat.isDirectory()) {
    throw new Error(`目标不是目录: ${relPath}`);
  }

  const lines = [];
  let count = 0;
  const maxItems = 220;

  function walk(dirPath, currentRel, depth, indent) {
    if (depth > maxDepth || count >= maxItems) return;
    let entries = [];
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch (_) {
      return;
    }
    entries.sort((a, b) => {
      if (a.isDirectory() !== b.isDirectory()) return a.isDirectory() ? -1 : 1;
      return a.name.localeCompare(b.name, 'zh-CN');
    });

    for (const ent of entries) {
      if (count >= maxItems) break;
      if (ent.isSymbolicLink()) continue;
      const childRel = currentRel === '.' ? ent.name : `${currentRel}/${ent.name}`;
      if (IGNORED_DIR_NAMES.has(ent.name.toLowerCase()) || isBlockedSensitiveRelPath(childRel)) {
        continue;
      }
      const childFull = path.join(dirPath, ent.name);
      if (ent.isDirectory()) {
        lines.push(`${indent}📁 ${ent.name}/`);
        count += 1;
        walk(childFull, childRel, depth + 1, indent + '  ');
      } else if (ent.isFile()) {
        let sz = 0;
        try {
          sz = fs.statSync(childFull).size;
        } catch (_) {}
        lines.push(`${indent}📄 ${ent.name} (${formatByteSize(sz)})`);
        count += 1;
      }
    }
  }

  walk(fullPath, relPath, 1, '');
  if (!lines.length) {
    return `工作区目录 (${relPath}) 当前为空。`;
  }
  const truncNote = count >= maxItems ? `\n...(已达单次展示上限 ${maxItems} 项，可指定更具体的 sub_dir 查看子目录)` : '';
  return `工作区目录结构 (${relPath}):\n${lines.join('\n')}${truncNote}`;
}

function toolReadWorkspaceFile(workspaceDir, args = {}) {
  const filePath = String(args.file_path || '').trim();
  if (!filePath) throw new Error('请提供 file_path 参数');
  const { fullPath, relPath } = resolveSafeWorkspacePath(workspaceDir, filePath, { allowRoot: false });
  const stat = fs.statSync(fullPath);
  if (stat.isDirectory()) {
    throw new Error(`${relPath} 是目录而非文件，请改用 list_workspace_files 查看`);
  }
  if (stat.size > 2 * 1024 * 1024) {
    throw new Error(`文件过大 (${formatByteSize(stat.size)})，超过 2MB 文本读取上限`);
  }
  const buf = fs.readFileSync(fullPath);
  if (isProbablyBinaryBuffer(buf)) {
    return `[二进制文件: ${relPath}，大小 ${formatByteSize(stat.size)}，无法作为纯文本读取]`;
  }

  const rawText = buf.toString('utf8');
  const allLines = rawText.split(/\r?\n/);
  const totalLines = allLines.length;
  const startLine = Math.max(1, Number(args.start_line) || 1);
  const requestedEnd = Number(args.end_line) || startLine + 249;
  const endLine = Math.min(totalLines, Math.min(requestedEnd, startLine + 349));

  const sliced = allLines.slice(startLine - 1, endLine);
  let numbered = sliced.map((line, idx) => `${startLine + idx}: ${line}`).join('\n');
  if (numbered.length > 28000) {
    numbered = numbered.slice(0, 28000) + '\n...(单行/单页字符超 28KB 已截断)';
  }
  return `文件: ${relPath} (显示第 ${startLine}-${endLine} 行，共 ${totalLines} 行)\n${numbered}`;
}

function toolSearchWorkspace(workspaceDir, args = {}) {
  const keyword = String(args.keyword || '').trim();
  if (!keyword) throw new Error('请提供要搜索的 keyword 关键词');
  const subDir = String(args.sub_dir || '.').trim() || '.';
  const { fullPath, relPath } = resolveSafeWorkspacePath(workspaceDir, subDir, { allowRoot: true });

  const hits = [];
  const maxHits = Math.max(1, Number(args.max_hits) || 50);
  let scannedFiles = 0;
  const maxScannedFiles = Math.max(1, Number(args.max_files) || 300);
  let hitFileLimit = false;
  let hitMatchLimit = false;
  const skippedLargeFiles = [];
  const needle = keyword.toLowerCase();

  function walkSearch(dirPath, currentRel) {
    if (hitMatchLimit || hitFileLimit) return;
    let entries = [];
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch (_) {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name, 'zh-CN'));
    for (const ent of entries) {
      if (hitMatchLimit || hitFileLimit) break;
      if (ent.isSymbolicLink()) continue;
      const childRel = currentRel === '.' ? ent.name : `${currentRel}/${ent.name}`;
      if (IGNORED_DIR_NAMES.has(ent.name.toLowerCase()) || isBlockedSensitiveRelPath(childRel)) continue;
      const childFull = path.join(dirPath, ent.name);
      if (ent.isDirectory()) {
        walkSearch(childFull, childRel);
      } else if (ent.isFile()) {
        try {
          const st = fs.statSync(childFull);
          if (st.size > 1024 * 1024) {
            skippedLargeFiles.push(`${childRel} (${formatByteSize(st.size)})`);
            continue;
          }
          if (scannedFiles >= maxScannedFiles) {
            hitFileLimit = true;
            break;
          }
          scannedFiles += 1;
          const buf = fs.readFileSync(childFull);
          if (isProbablyBinaryBuffer(buf)) continue;
          const lines = buf.toString('utf8').split(/\r?\n/);
          for (let i = 0; i < lines.length; i++) {
            if (lines[i].toLowerCase().includes(needle)) {
              hits.push(`${childRel}:${i + 1}: ${lines[i].trim().slice(0, 160)}`);
              if (hits.length >= maxHits) {
                hitMatchLimit = true;
                break;
              }
            }
          }
        } catch (_) {}
      }
    }
  }

  const rootStat = fs.statSync(fullPath);
  if (rootStat.isFile()) {
    if (rootStat.size > 2 * 1024 * 1024) {
      throw new Error(`目标搜索文件过大 (${formatByteSize(rootStat.size)})，超过 2MB 文本检索上限`);
    }
    scannedFiles = 1;
    const buf = fs.readFileSync(fullPath);
    if (!isProbablyBinaryBuffer(buf)) {
      const lines = buf.toString('utf8').split(/\r?\n/);
      lines.forEach((ln, i) => {
        if (hits.length < maxHits && ln.toLowerCase().includes(needle)) {
          hits.push(`${relPath}:${i + 1}: ${ln.trim().slice(0, 160)}`);
        } else if (hits.length >= maxHits && ln.toLowerCase().includes(needle)) {
          hitMatchLimit = true;
        }
      });
    }
  } else {
    walkSearch(fullPath, relPath);
  }

  const partialReasons = [];
  if (hitFileLimit) {
    partialReasons.push(`已达单次最多扫描 ${maxScannedFiles} 个文件的上限，后续目录尚未扫描`);
  }
  if (skippedLargeFiles.length > 0) {
    partialReasons.push(
      `已跳过 ${skippedLargeFiles.length} 个超过 1MB 的大文件（如 ${skippedLargeFiles.slice(0, 3).join(', ')}）`
    );
  }
  if (hitMatchLimit) {
    partialReasons.push(`命中数已达单次展示上限 ${maxHits} 处`);
  }

  if (!hits.length) {
    if (partialReasons.length > 0) {
      return (
        `【部分扫描 · 暂未命中】在前 ${scannedFiles} 个已扫描文本文件中未找到关键词 "${keyword}"（范围: ${relPath}）。\n` +
        `⚠️ 未覆盖范围说明：${partialReasons.join('；')}。\n` +
        `💡 建议：传入更具体的 sub_dir 子目录缩小搜索范围，或使用 read_workspace_file 直接按行读取目标大文件。`
      );
    }
    return `已在工作区 (${relPath}) 完整扫描全部 ${scannedFiles} 个合格文本文件，确认未命中关键词 "${keyword}"。`;
  }

  const coverageTail =
    partialReasons.length > 0
      ? `\n\n[扫描覆盖说明: 本次共扫描 ${scannedFiles} 个文件；${partialReasons.join('；')}。如需精确检索其余子目录可指定 sub_dir]`
      : '';
  return `搜索 "${keyword}" 共命中 ${hits.length} 处:\n${hits.join('\n')}${coverageTail}`;
}

function parseStrictBoolean(val, defaultVal = false) {
  if (typeof val === 'boolean') return val;
  if (typeof val === 'string') {
    const norm = val.trim().toLowerCase();
    if (norm === 'true') return true;
    if (norm === 'false') return false;
  }
  return defaultVal;
}

function toolWriteWorkspaceFile(workspaceDir, args = {}, readOnly = false) {
  if (readOnly) {
    throw new Error('当前会话已开启「🔒 仅讨论(只读)」锁，禁止创建或修改工作区文件。');
  }
  if (typeof args.file_path !== 'string' || !args.file_path.trim()) {
    throw new Error('请提供非空字符串类型的 file_path 参数');
  }
  const filePath = args.file_path.trim();
  if (typeof args.content !== 'string') {
    throw new Error('请显式提供字符串类型的 content 参数');
  }
  const content = args.content;
  if (Buffer.byteLength(content, 'utf8') > 1.5 * 1024 * 1024) {
    throw new Error('单次写入内容超过 1.5MB 安全上限');
  }

  const { fullPath, relPath } = resolveSafeWorkspacePath(workspaceDir, filePath, { allowRoot: false, forWrite: true });
  if (fs.existsSync(fullPath) && fs.statSync(fullPath).isDirectory()) {
    throw new Error(`目标路径已存在同名目录，无法写入文件: ${relPath}`);
  }
  fs.mkdirSync(path.dirname(fullPath), { recursive: true });
  // Re-verify parent directory has no symlink race before writing
  resolveSafeWorkspacePath(workspaceDir, filePath, { allowRoot: false, forWrite: true });
  const existed = fs.existsSync(fullPath);
  fs.writeFileSync(fullPath, content, 'utf8');
  const lineCount = content.split(/\r?\n/).length;
  return `已成功${existed ? '更新' : '新建'}文件 ${relPath}（共 ${lineCount} 行，${formatByteSize(
    Buffer.byteLength(content, 'utf8')
  )}）。`;
}

function toolEditWorkspaceFile(workspaceDir, args = {}, readOnly = false) {
  if (readOnly) {
    throw new Error('当前会话已开启「🔒 仅讨论(只读)」锁，禁止修改工作区文件。');
  }
  if (typeof args.file_path !== 'string' || !args.file_path.trim()) {
    throw new Error('请提供非空字符串类型的 file_path 参数');
  }
  const filePath = args.file_path.trim();
  if (typeof args.old_text !== 'string' || !args.old_text) {
    throw new Error('请提供非空的字符串参数 old_text');
  }
  if (typeof args.new_text !== 'string') {
    throw new Error('请显式提供字符串参数 new_text（若需删除原片段请传空字符串 ""）');
  }
  if (args.replace_all !== undefined) {
    const isValidBool =
      typeof args.replace_all === 'boolean' ||
      (typeof args.replace_all === 'string' && /^(true|false)$/i.test(args.replace_all.trim()));
    if (!isValidBool) {
      throw new Error('replace_all 参数必须为布尔值 true 或 false');
    }
  }
  const oldText = args.old_text;
  const newText = args.new_text;
  const replaceAll = parseStrictBoolean(args.replace_all, false);

  const { fullPath, relPath } = resolveSafeWorkspacePath(workspaceDir, filePath, { allowRoot: false, forWrite: true });
  if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
    throw new Error(`要编辑的文件不存在: ${relPath}`);
  }
  const stat = fs.statSync(fullPath);
  if (stat.size > 2 * 1024 * 1024) {
    throw new Error(`目标文件过大 (${formatByteSize(stat.size)})，超过 2MB 安全编辑上限`);
  }

  const rawBuf = fs.readFileSync(fullPath);
  if (isProbablyBinaryBuffer(rawBuf)) {
    throw new Error(`目标文件为二进制格式 (${relPath})，禁止使用纯文本替换编辑`);
  }
  const hasUtf8Bom = rawBuf.length >= 3 && rawBuf[0] === 0xef && rawBuf[1] === 0xbb && rawBuf[2] === 0xbf;
  let raw;
  try {
    raw = STRICT_UTF8_DECODER.decode(rawBuf);
  } catch (_) {
    throw new Error(`目标文件不是有效的 UTF-8 编码 (${relPath})，为防止产生乱码已拒绝修改`);
  }

  // Prefer CRLF-normalized match first on pure CRLF files when oldText uses LF so bare "\n" never splits "\r\n" into "\r\r\n"
  const hasCrlf = raw.includes('\r\n');
  const hasBareLf = /(^|[^\r])\n/.test(raw);
  const pureCrlf = hasCrlf && !hasBareLf;
  let targetOld = oldText;

  if (pureCrlf && oldText.includes('\n') && !oldText.includes('\r\n')) {
    const crlfCandidate = oldText.replace(/\n/g, '\r\n');
    if (raw.includes(crlfCandidate)) {
      targetOld = crlfCandidate;
    } else if (!raw.includes(targetOld)) {
      throw new Error(`在 ${relPath} 中未找到完全匹配的 old_text，请先用 read_workspace_file 核对最新文件内容。`);
    }
  } else if (!raw.includes(targetOld)) {
    const crlfCandidate = oldText.replace(/\r\n/g, '\n').replace(/\n/g, '\r\n');
    const lfCandidate = oldText.replace(/\r\n/g, '\n');
    if (raw.includes(crlfCandidate)) {
      targetOld = crlfCandidate;
    } else if (raw.includes(lfCandidate)) {
      targetOld = lfCandidate;
    } else {
      throw new Error(`在 ${relPath} 中未找到完全匹配的 old_text，请先用 read_workspace_file 核对最新文件内容。`);
    }
  }

  const firstIdx = raw.indexOf(targetOld);
  if (firstIdx < 0) {
    throw new Error(`在 ${relPath} 中未找到完全匹配的 old_text。`);
  }
  const secondIdx = raw.indexOf(targetOld, firstIdx + 1);
  if (!replaceAll && secondIdx >= 0) {
    let count = 2;
    let pos = secondIdx + targetOld.length;
    while (count < 20 && (pos = raw.indexOf(targetOld, pos)) >= 0) {
      count += 1;
      pos += targetOld.length;
    }
    throw new Error(
      `old_text 在 ${relPath} 中出现了 ${count >= 20 ? '20+' : count} 次，位置不唯一。请在 old_text 中补充前后上下文行，或显式设置 replace_all: true。`
    );
  }

  let matchCount = 1;
  if (replaceAll && secondIdx >= 0) {
    matchCount = 0;
    let pos = 0;
    while ((pos = raw.indexOf(targetOld, pos)) >= 0) {
      matchCount += 1;
      pos += targetOld.length;
    }
  }

  const formattedNew =
    targetOld.includes('\r\n') || pureCrlf
      ? newText.replace(/\r\n/g, '\n').replace(/\n/g, '\r\n')
      : newText;

  const actualReplacements = replaceAll ? matchCount : 1;
  const estBytes =
    rawBuf.length +
    actualReplacements * (Buffer.byteLength(formattedNew, 'utf8') - Buffer.byteLength(targetOld, 'utf8'));
  if (estBytes > 2 * 1024 * 1024) {
    throw new Error('替换后的文件体积将超过 2MB 安全上限，已中止写入');
  }

  let finalBody;
  if (replaceAll) {
    finalBody = raw.split(targetOld).join(formattedNew);
  } else {
    finalBody = raw.slice(0, firstIdx) + formattedNew + raw.slice(firstIdx + targetOld.length);
  }

  // Re-verify safe path right before write and preserve UTF-8 BOM if present
  resolveSafeWorkspacePath(workspaceDir, filePath, { allowRoot: false, forWrite: true });
  fs.writeFileSync(fullPath, hasUtf8Bom ? '\uFEFF' + finalBody : finalBody, 'utf8');
  return `已成功编辑文件 ${relPath}（替换 ${actualReplacements} 处）。`;
}

// ==================== Schema Definitions & Executor ====================

function getWorkspaceToolSchemas(readOnly = false) {
  const baseTools = [
    {
      name: 'list_workspace_files',
      description: '列出当前共享工作区（项目目录）下的文件夹与文件结构树。在阅读或修改项目前优先调用以了解目录结构。',
      parameters: {
        type: 'object',
        properties: {
          sub_dir: { type: 'string', description: '相对工作区根目录的子路径，默认为 "."' },
          max_depth: { type: 'integer', description: '遍历层级深度（1~4），默认为 2' }
        }
      }
    },
    {
      name: 'read_workspace_file',
      description: '读取当前共享工作区内的代码、文档或配置文件内容（带行号）。',
      parameters: {
        type: 'object',
        properties: {
          file_path: { type: 'string', description: '相对工作区根目录的文件路径，如 "docs/API.md" 或 "web/index.html"' },
          start_line: { type: 'integer', description: '起始行号（从 1 开始，可选）' },
          end_line: { type: 'integer', description: '结束行号（可选，单次最多读取 350 行）' }
        },
        required: ['file_path']
      }
    },
    {
      name: 'search_workspace',
      description: '在当前共享工作区所有文本文件中检索指定关键词，返回匹配的文件路径、行号与代码预览。',
      parameters: {
        type: 'object',
        properties: {
          keyword: { type: 'string', description: '要搜索的函数名、接口路径或关键词' },
          sub_dir: { type: 'string', description: '可选：限定在某个子目录下搜索，默认 "."' }
        },
        required: ['keyword']
      }
    }
  ];

  if (!readOnly) {
    baseTools.push(
      {
        name: 'write_workspace_file',
        description: '在当前共享工作区内新建文件或完整覆写已有文件（会自动创建不存在的父目录）。',
        parameters: {
          type: 'object',
          properties: {
            file_path: { type: 'string', description: '相对工作区根目录的目标文件路径，如 "server/app.js"' },
            content: { type: 'string', description: '要写入文件的完整文本内容' }
          },
          required: ['file_path', 'content']
        }
      },
      {
        name: 'edit_workspace_file',
        description: '精准替换共享工作区已有文件中的指定文本片段（适合局部修改，无需重写整个长文件）。',
        parameters: {
          type: 'object',
          properties: {
            file_path: { type: 'string', description: '相对工作区根目录的目标文件路径' },
            old_text: { type: 'string', description: '原文件中需要被替换的精确片段' },
            new_text: { type: 'string', description: '替换后的新文本片段' },
            replace_all: { type: 'boolean', description: '是否替换所有匹配项，默认 false 仅替换第一处' }
          },
          required: ['file_path', 'old_text', 'new_text']
        }
      }
    );
  }

  return {
    openAiTools: baseTools.map(t => ({
      type: 'function',
      function: {
        name: t.name,
        description: t.description,
        parameters: t.parameters
      }
    })),
    geminiTools: [
      {
        functionDeclarations: baseTools.map(t => ({
          name: t.name,
          description: t.description,
          parameters: t.parameters
        }))
      }
    ]
  };
}

function executeWorkspaceToolCall({ name, rawArgs, workspaceDir, readOnly = false, onWriteRelPath }) {
  if (typeof rawArgs === 'string' && rawArgs.length > 2 * 1024 * 1024) {
    return { ok: false, summary: 'oversized_args', output: '工具参数超过 2MB 安全上限' };
  }
  let parsedArgs = {};
  if (typeof rawArgs === 'string') {
    const trimmed = rawArgs.trim();
    if (trimmed) {
      try {
        parsedArgs = JSON.parse(trimmed);
      } catch (err) {
        return { ok: false, summary: rawArgs.slice(0, 80), output: `工具参数 JSON 解析失败: ${err.message}` };
      }
    }
  } else if (rawArgs && typeof rawArgs === 'object') {
    parsedArgs = rawArgs;
  }

  const summaryHint =
    parsedArgs.file_path || parsedArgs.keyword || parsedArgs.sub_dir || Object.values(parsedArgs)[0] || '';

  try {
    let resultText = '';
    switch (name) {
      case 'list_workspace_files':
        resultText = toolListWorkspaceFiles(workspaceDir, parsedArgs);
        break;
      case 'read_workspace_file':
        resultText = toolReadWorkspaceFile(workspaceDir, parsedArgs);
        break;
      case 'search_workspace':
        resultText = toolSearchWorkspace(workspaceDir, parsedArgs);
        break;
      case 'write_workspace_file': {
        const resolved = resolveSafeWorkspacePath(workspaceDir, parsedArgs.file_path || '', {
          allowRoot: false,
          forWrite: true
        });
        resultText = toolWriteWorkspaceFile(workspaceDir, parsedArgs, readOnly);
        onWriteRelPath?.(resolved.relPath);
        break;
      }
      case 'edit_workspace_file': {
        const resolved = resolveSafeWorkspacePath(workspaceDir, parsedArgs.file_path || '', {
          allowRoot: false,
          forWrite: true
        });
        resultText = toolEditWorkspaceFile(workspaceDir, parsedArgs, readOnly);
        onWriteRelPath?.(resolved.relPath);
        break;
      }
      default:
        return { ok: false, summary: String(summaryHint), output: `未知工具名称: ${name}` };
    }
    return { ok: true, summary: String(summaryHint), output: resultText };
  } catch (err) {
    return { ok: false, summary: String(summaryHint), output: `工具执行失败: ${err?.message || String(err)}` };
  }
}

// ==================== Multi-level UI Tree & Built-in Safe File Preview ====================

function getWorkspaceTreeForUi(workspaceDir, maxDepth = 4, maxTotal = 360) {
  if (!workspaceDir || isUncPath(workspaceDir) || !fs.existsSync(workspaceDir)) return [];
  let realRoot;
  try {
    realRoot = realpathNativeSafe(workspaceDir);
  } catch (_) {
    return [];
  }

  let total = 0;
  function buildNodes(dirPath, relPrefix, depth) {
    if (depth > maxDepth || total >= maxTotal) return [];
    let entries = [];
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch (_) {
      return [];
    }
    entries.sort((a, b) => {
      if (a.isDirectory() !== b.isDirectory()) return a.isDirectory() ? -1 : 1;
      return a.name.localeCompare(b.name, 'zh-CN');
    });

    const nodes = [];
    for (const ent of entries) {
      if (total >= maxTotal) break;
      if (ent.name.startsWith('.') && ent.name !== '.env.example') {
        if (IGNORED_DIR_NAMES.has(ent.name.toLowerCase()) || ent.name.startsWith('.')) continue;
      }
      if (IGNORED_DIR_NAMES.has(ent.name.toLowerCase())) continue;
      if (ent.isSymbolicLink()) continue;

      const relPath = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      if (isBlockedSensitiveRelPath(relPath)) continue;

      const full = path.join(dirPath, ent.name);
      let size = 0;
      let mtime = 0;
      try {
        const st = fs.statSync(full);
        size = st.size;
        mtime = st.mtimeMs;
      } catch (_) {}

      total += 1;
      if (ent.isDirectory()) {
        nodes.push({
          name: ent.name,
          relPath,
          path: full,
          isDir: true,
          size: 0,
          mtime,
          children: buildNodes(full, relPath, depth + 1)
        });
      } else if (ent.isFile()) {
        nodes.push({
          name: ent.name,
          relPath,
          path: full,
          isDir: false,
          size,
          mtime
        });
      }
    }
    return nodes;
  }

  return buildNodes(realRoot, '', 1);
}

function previewWorkspaceFileForUi(workspaceDir, targetPath) {
  const { fullPath, relPath } = resolveSafeWorkspacePath(workspaceDir, targetPath, { allowRoot: false });
  const stat = fs.statSync(fullPath);
  if (!stat.isFile()) {
    throw new Error('所选路径不是常规文件');
  }

  const ext = path.extname(fullPath).toLowerCase();
  const imgExts = new Set(['.png', '.jpg', '.jpeg', '.webp', '.gif', '.bmp', '.svg']);
  if (imgExts.has(ext) && ext !== '.svg') {
    return {
      ok: true,
      kind: 'image',
      name: path.basename(fullPath),
      relPath,
      path: fullPath,
      size: stat.size,
      fileUrl: pathToFileURL(fullPath).href
    };
  }

  if (stat.size > 600 * 1024) {
    return {
      ok: true,
      kind: 'large',
      name: path.basename(fullPath),
      relPath,
      path: fullPath,
      size: stat.size,
      content: `文件体积为 ${formatByteSize(stat.size)}（超过 600KB 内置快速预览上限），请点击右上角「外部程序打开」查看。`
    };
  }

  const buf = fs.readFileSync(fullPath);
  if (isProbablyBinaryBuffer(buf)) {
    return {
      ok: true,
      kind: 'binary',
      name: path.basename(fullPath),
      relPath,
      path: fullPath,
      size: stat.size,
      content: `该文件为二进制格式 (${formatByteSize(stat.size)})，不支持纯文本渲染。`
    };
  }

  const content = buf.toString('utf8');
  let kind = 'code';
  if (ext === '.md' || ext === '.markdown') kind = 'markdown';
  else if (ext === '.html' || ext === '.htm') kind = 'html';
  else if (ext === '.svg') kind = 'svg';

  return {
    ok: true,
    kind,
    ext: ext.replace(/^\./, ''),
    name: path.basename(fullPath),
    relPath,
    path: fullPath,
    fileUrl: kind === 'html' ? pathToFileURL(fullPath).href : '',
    size: stat.size,
    content
  };
}

module.exports = {
  resolveSafeWorkspacePath,
  isBlockedSensitiveRelPath,
  getWorkspaceToolSchemas,
  executeWorkspaceToolCall,
  getWorkspaceTreeForUi,
  previewWorkspaceFileForUi
};
