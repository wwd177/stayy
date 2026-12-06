const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { resolveSafeWorkspacePath, isBlockedSensitiveRelPath } = require('./workspace_tools');

const SKIP_SCAN_DIRS = new Set([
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
  '.vs',
  'dist',
  'build'
]);

const MAX_SNAPSHOT_FILE_BYTES = 1.5 * 1024 * 1024; // 1.5MB per file for reversible content snapshot
const MAX_TOTAL_BASELINE_BYTES = 36 * 1024 * 1024; // 36MB total RAM budget per turn baseline
const MAX_STORED_SNAPSHOTS = 60;

function sha1Buffer(buf) {
  return crypto.createHash('sha1').update(buf).digest('hex');
}

/**
 * Compute deterministic content SHA-1 for any file size via streaming 64KB chunks without holding giant buffers in RAM.
 * Ensures baseline sampling, post-turn snapshot, and revert conflict checks ALWAYS compare the exact same fingerprint kind (#14).
 */
function computeFileSha1Sync(fullPath) {
  const hash = crypto.createHash('sha1');
  const fd = fs.openSync(fullPath, 'r');
  try {
    const chunkBuf = Buffer.allocUnsafe(65536);
    while (true) {
      const bytesRead = fs.readSync(fd, chunkBuf, 0, chunkBuf.length, null);
      if (bytesRead <= 0) break;
      hash.update(bytesRead === chunkBuf.length ? chunkBuf : chunkBuf.subarray(0, bytesRead));
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

function probeIsBinaryFileSync(fullPath) {
  const fd = fs.openSync(fullPath, 'r');
  try {
    const probe = Buffer.allocUnsafe(4096);
    const bytesRead = fs.readSync(fd, probe, 0, probe.length, 0);
    for (let i = 0; i < bytesRead; i++) {
      if (probe[i] === 0) return true;
    }
    return false;
  } finally {
    fs.closeSync(fd);
  }
}

function isBinaryBuffer(buf) {
  if (!buf || !buf.length) return false;
  const n = Math.min(buf.length, 4096);
  for (let i = 0; i < n; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function realpathNativeSafe(p) {
  if (typeof fs.realpathSync.native === 'function') {
    return fs.realpathSync.native(p);
  }
  return fs.realpathSync(p);
}

function normalizeRelKey(relPath) {
  const norm = String(relPath || '').replace(/\\/g, '/');
  return process.platform === 'win32' ? norm.toLowerCase() : norm;
}

function lookupScanEntry(scanMap, relPath) {
  if (!scanMap) return { key: relPath, entry: undefined };
  if (scanMap.has(relPath)) return { key: relPath, entry: scanMap.get(relPath) };
  if (process.platform === 'win32' && scanMap._lowerToCanonical) {
    const canon = scanMap._lowerToCanonical.get(String(relPath || '').replace(/\\/g, '/').toLowerCase());
    if (canon && scanMap.has(canon)) {
      return { key: canon, entry: scanMap.get(canon) };
    }
  }
  return { key: relPath, entry: undefined };
}

function hasRelPathInSet(relSet, relPath) {
  if (!(relSet instanceof Set) || relSet.size === 0) return false;
  if (relSet.has(relPath)) return true;
  if (process.platform !== 'win32') return false;
  const lower = String(relPath || '').replace(/\\/g, '/').toLowerCase();
  for (const item of relSet) {
    if (String(item || '').replace(/\\/g, '/').toLowerCase() === lower) return true;
  }
  return false;
}

function isPathInUnreadable(scanMap, relPath) {
  if (!scanMap) return false;
  const cmp = normalizeRelKey(relPath);
  if (scanMap._unreadablePaths && scanMap._unreadablePaths.size > 0) {
    for (const up of scanMap._unreadablePaths) {
      if (normalizeRelKey(up) === cmp) return true;
    }
  }
  if (scanMap._unreadableDirs && scanMap._unreadableDirs.size > 0) {
    for (const ud of scanMap._unreadableDirs) {
      if (ud === '.' || ud === '') return true;
      const dCmp = normalizeRelKey(ud);
      if (cmp === dCmp || cmp.startsWith(dCmp + '/')) return true;
    }
  }
  return false;
}

/**
 * Scan workspace files cleanly into a Map<relPath, { size, mtimeMs, ctimeMs, sha1, buf, isBinary, tooLarge, scanOrder }>
 * Preserves explicit truncation metadata (_truncated, _completeRelSet, _scanStartedAt) and transient unreadable sets
 * so unscanned tail regions or transient EBUSY/EACCES failures are never misclassified as newly added/deleted files (#07).
 */
function scanWorkspaceState(workspaceDir, options = {}) {
  const map = new Map();
  map._truncated = false;
  map._scanStartedAt = Date.now();
  map._existingDirs = new Set();
  map._fullyEnumeratedDirs = new Set();
  map._lowerToCanonical = new Map();
  map._unreadablePaths = new Set();
  map._unreadableDirs = new Set();

  if (!workspaceDir || /^[\\/]{2}/.test(workspaceDir) || !fs.existsSync(workspaceDir)) {
    return map;
  }
  let realRoot;
  try {
    realRoot = realpathNativeSafe(workspaceDir);
  } catch (_) {
    return map;
  }

  let totalBufferedBytes = 0;
  let scannedCount = 0;
  const maxFiles = Math.max(1, Number(options.maxFiles) || 12000);
  let hitLimit = false;
  let lastScannedRelPath = '';

  function walk(dirPath, relPrefix) {
    if (hitLimit) return;
    let entries = [];
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch (_) {
      map._unreadableDirs.add(relPrefix || '.');
      return;
    }
    // Deterministic lexicographical traversal order so scanned vs. unscanned regions are strictly partitioned
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    let completedThisDir = true;
    for (const ent of entries) {
      if (ent.isSymbolicLink()) continue;
      const lower = ent.name.toLowerCase();
      if (SKIP_SCAN_DIRS.has(lower)) continue;
      const relPath = relPrefix ? `${relPrefix}/${ent.name}` : ent.name;
      if (isBlockedSensitiveRelPath(relPath)) continue;

      if (scannedCount >= maxFiles) {
        hitLimit = true;
        completedThisDir = false;
        break;
      }

      const fullPath = path.join(dirPath, ent.name);
      if (ent.isDirectory()) {
        map._existingDirs.add(relPath);
        walk(fullPath, relPath);
        if (hitLimit) {
          completedThisDir = false;
          break;
        }
      } else if (ent.isFile()) {
        try {
          const st = fs.statSync(fullPath);
          scannedCount += 1;
          lastScannedRelPath = relPath;
          if (st.size <= MAX_SNAPSHOT_FILE_BYTES && totalBufferedBytes + st.size <= MAX_TOTAL_BASELINE_BYTES) {
            const buf = fs.readFileSync(fullPath);
            totalBufferedBytes += buf.length;
            map.set(relPath, {
              size: st.size,
              mtimeMs: st.mtimeMs,
              ctimeMs: st.ctimeMs || st.mtimeMs,
              sha1: sha1Buffer(buf),
              buf,
              isBinary: isBinaryBuffer(buf),
              tooLarge: false
            });
          } else {
            map.set(relPath, {
              size: st.size,
              mtimeMs: st.mtimeMs,
              ctimeMs: st.ctimeMs || st.mtimeMs,
              sha1: computeFileSha1Sync(fullPath),
              buf: null,
              isBinary: probeIsBinaryFileSync(fullPath) || st.size > MAX_SNAPSHOT_FILE_BYTES,
              tooLarge: true
            });
          }
          if (process.platform === 'win32') {
            map._lowerToCanonical.set(relPath.toLowerCase(), relPath);
          }
        } catch (err) {
          if (!err || err.code !== 'ENOENT') {
            map._unreadablePaths.add(relPath);
            completedThisDir = false;
          }
        }
      }
    }
    if (completedThisDir && !hitLimit) {
      map._fullyEnumeratedDirs.add(relPrefix || '.');
    }
  }

  walk(realRoot, '');
  map._truncated = hitLimit;
  map._maxFiles = maxFiles;
  map._lastScannedRelPath = lastScannedRelPath;
  return map;
}

function isRelPathInScannedRegion(scanMap, relPath) {
  if (!scanMap) return true;
  if (isPathInUnreadable(scanMap, relPath)) return false;
  if (!scanMap._truncated) return true;
  if (lookupScanEntry(scanMap, relPath).entry) return true;
  const parentDir = path.posix.dirname(String(relPath || '').replace(/\\/g, '/'));
  if (scanMap._fullyEnumeratedDirs && hasRelPathInSet(scanMap._fullyEnumeratedDirs, parentDir)) {
    return true;
  }
  // Compare segment-by-segment using exact same code-unit order as walk()
  const lastRel = scanMap._lastScannedRelPath || '';
  if (!lastRel) return false;
  const aParts = String(relPath).split('/');
  const bParts = String(lastRel).split('/');
  const len = Math.min(aParts.length, bParts.length);
  for (let i = 0; i < len; i++) {
    if (aParts[i] < bParts[i]) return true;
    if (aParts[i] > bParts[i]) return false;
  }
  return aParts.length <= bParts.length;
}

function splitCodeLines(str) {
  if (!str) return [];
  const norm = str.replace(/\r\n/g, '\n');
  return norm.endsWith('\n') ? norm.slice(0, -1).split('\n') : norm.split('\n');
}

/**
 * Compute compact Unified Diff hunks & +/- counts between two strings.
 */
function computeLineDiff(beforeStr, afterStr, contextLines = 3) {
  const aLines = splitCodeLines(beforeStr);
  const bLines = splitCodeLines(afterStr);

  let prefix = 0;
  const minLen = Math.min(aLines.length, bLines.length);
  while (prefix < minLen && aLines[prefix] === bLines[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < aLines.length - prefix &&
    suffix < bLines.length - prefix &&
    aLines[aLines.length - 1 - suffix] === bLines[bLines.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const aMid = aLines.slice(prefix, aLines.length - suffix);
  const bMid = bLines.slice(prefix, bLines.length - suffix);

  if (aMid.length === 0 && bMid.length === 0) {
    return { added: 0, removed: 0, hunks: [] };
  }

  const ops = []; // Array<{ type: 'eq'|'del'|'add', text, oldNo, newNo }>
  for (let i = 0; i < prefix; i++) {
    ops.push({ type: 'eq', text: aLines[i], oldNo: i + 1, newNo: i + 1 });
  }

  // Exact LCS when middle section fits comfortably in DP matrix; otherwise clean replace block
  if (aMid.length * bMid.length <= 280000) {
    const n = aMid.length;
    const m = bMid.length;
    const dp = Array.from({ length: n + 1 }, () => new Int32Array(m + 1));
    for (let i = n - 1; i >= 0; i--) {
      for (let j = m - 1; j >= 0; j--) {
        if (aMid[i] === bMid[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
        else dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
    let i = 0;
    let j = 0;
    let oldNo = prefix + 1;
    let newNo = prefix + 1;
    while (i < n && j < m) {
      if (aMid[i] === bMid[j]) {
        ops.push({ type: 'eq', text: aMid[i], oldNo: oldNo++, newNo: newNo++ });
        i += 1;
        j += 1;
      } else if (dp[i + 1][j] >= dp[i][j + 1]) {
        ops.push({ type: 'del', text: aMid[i++], oldNo: oldNo++, newNo: null });
      } else {
        ops.push({ type: 'add', text: bMid[j++], oldNo: null, newNo: newNo++ });
      }
    }
    while (i < n) ops.push({ type: 'del', text: aMid[i++], oldNo: oldNo++, newNo: null });
    while (j < m) ops.push({ type: 'add', text: bMid[j++], oldNo: null, newNo: newNo++ });
  } else {
    let oldNo = prefix + 1;
    let newNo = prefix + 1;
    for (const line of aMid) ops.push({ type: 'del', text: line, oldNo: oldNo++, newNo: null });
    for (const line of bMid) ops.push({ type: 'add', text: line, oldNo: null, newNo: newNo++ });
  }

  const aSuffixStart = aLines.length - suffix;
  const bSuffixStart = bLines.length - suffix;
  for (let k = 0; k < suffix; k++) {
    ops.push({
      type: 'eq',
      text: aLines[aSuffixStart + k],
      oldNo: aSuffixStart + k + 1,
      newNo: bSuffixStart + k + 1
    });
  }

  let added = 0;
  let removed = 0;
  const changedIndices = [];
  ops.forEach((op, idx) => {
    if (op.type === 'add') {
      added += 1;
      changedIndices.push(idx);
    } else if (op.type === 'del') {
      removed += 1;
      changedIndices.push(idx);
    }
  });

  // Group into context hunks (cap total lines at 450 so giant generated files never lag UI)
  const hunks = [];
  let totalEmittedLines = 0;
  const maxTotalDiffLines = 450;

  if (changedIndices.length > 0) {
    let rangeStart = Math.max(0, changedIndices[0] - contextLines);
    let rangeEnd = Math.min(ops.length - 1, changedIndices[0] + contextLines);

    const ranges = [];
    for (let c = 1; c < changedIndices.length; c++) {
      const s = Math.max(0, changedIndices[c] - contextLines);
      const e = Math.min(ops.length - 1, changedIndices[c] + contextLines);
      if (s <= rangeEnd + 1) {
        rangeEnd = Math.max(rangeEnd, e);
      } else {
        ranges.push([rangeStart, rangeEnd]);
        rangeStart = s;
        rangeEnd = e;
      }
    }
    ranges.push([rangeStart, rangeEnd]);

    for (const [s, e] of ranges) {
      if (totalEmittedLines >= maxTotalDiffLines) break;
      const slice = ops.slice(s, Math.min(e + 1, s + (maxTotalDiffLines - totalEmittedLines)));
      totalEmittedLines += slice.length;
      hunks.push({
        lines: slice.map(item => ({
          t: item.type,
          o: item.oldNo,
          n: item.newNo,
          v: item.text.length > 320 ? item.text.slice(0, 320) + ' …' : item.text
        }))
      });
    }
  }

  return { added, removed, hunks };
}

function pruneOldSnapshots(snapDir) {
  try {
    const files = fs
      .readdirSync(snapDir)
      .filter(f => f.startsWith('snap-') && f.endsWith('.json'))
      .map(f => {
        const full = path.join(snapDir, f);
        return { full, mtime: fs.statSync(full).mtimeMs };
      })
      .sort((a, b) => b.mtime - a.mtime);

    for (let i = MAX_STORED_SNAPSHOTS; i < files.length; i++) {
      try {
        fs.unlinkSync(files[i].full);
      } catch (_) {}
    }
  } catch (_) {}
}

function inspectSingleWorkspaceFile(workspaceDir, relPath) {
  try {
    const { fullPath } = resolveSafeWorkspacePath(workspaceDir, relPath, { allowRoot: false });
    if (!fs.existsSync(fullPath)) return null;
    const st = fs.statSync(fullPath);
    if (!st.isFile()) return null;
    if (st.size <= MAX_SNAPSHOT_FILE_BYTES) {
      const buf = fs.readFileSync(fullPath);
      return {
        size: st.size,
        mtimeMs: st.mtimeMs,
        ctimeMs: st.ctimeMs || st.mtimeMs,
        sha1: sha1Buffer(buf),
        buf,
        isBinary: isBinaryBuffer(buf),
        tooLarge: false
      };
    }
    return {
      size: st.size,
      mtimeMs: st.mtimeMs,
      ctimeMs: st.ctimeMs || st.mtimeMs,
      sha1: computeFileSha1Sync(fullPath),
      buf: null,
      isBinary: probeIsBinaryFileSync(fullPath) || true,
      tooLarge: true
    };
  } catch (_) {
    return null;
  }
}

/**
 * Compare post-turn workspace state against pre-turn baseline, persist reversible snapshot under dataDir/snapshots, and return compact message metadata.
 * Enforces:
 * - #06 Concurrent writer attribution (unattributed concurrent files are excluded from one-click revert)
 * - #07 Large-workspace scan truncation safety (unscanned baseline tail preserves 'unknown' state and never deletes pre-existing files)
 * - #13 / #14 Per-file revert status & unified content SHA-1 fingerprints across budget boundaries
 */
function finalizeTurnSnapshot({
  workspaceDir,
  dataDir,
  baseline,
  allowedRelPaths = null,
  claimedRelPaths = null,
  excludedRelPaths = null,
  concurrentSharedWs = false,
  scanOptions = {},
  chatId,
  messageId,
  agentName
}) {
  if (!baseline || !workspaceDir || !dataDir) return null;
  if (allowedRelPaths instanceof Set && allowedRelPaths.size === 0) {
    return null;
  }
  const effectiveScanOpts = {
    ...scanOptions,
    maxFiles: scanOptions.maxFiles || baseline._maxFiles || 12000
  };
  const afterMap = scanWorkspaceState(workspaceDir, effectiveScanOpts);

  const rawPaths =
    allowedRelPaths instanceof Set
      ? [...allowedRelPaths]
      : [...baseline.keys(), ...afterMap.keys()];
  const dedupedPaths = new Map(); // normKey -> canonicalRel
  for (const rawRel of rawPaths) {
    const norm = String(rawRel || '').replace(/\\/g, '/');
    if (!norm) continue;
    const key = normalizeRelKey(norm);
    const preHit = lookupScanEntry(baseline, norm);
    const postHit = lookupScanEntry(afterMap, norm);
    const canonical = postHit.entry ? postHit.key : preHit.entry ? preHit.key : norm;
    if (!dedupedPaths.has(key)) {
      dedupedPaths.set(key, canonical);
    }
  }
  const allPaths = new Set(dedupedPaths.values());
  const changedEntries = [];

  for (const relPath of allPaths) {
    if (hasRelPathInSet(excludedRelPaths, relPath)) {
      if (!hasRelPathInSet(claimedRelPaths, relPath)) {
        continue;
      }
    }

    const preLookup = lookupScanEntry(baseline, relPath);
    const postLookup = lookupScanEntry(afterMap, relPath);
    const pre = preLookup.entry;
    let post = postLookup.entry;
    const canonicalRel = postLookup.entry ? postLookup.key : preLookup.entry ? preLookup.key : relPath;

    // If afterMap truncated before reaching relPath (or allowedRelPaths explicitly named a file past scan limit), probe exact file on disk!
    if (!post && (allowedRelPaths instanceof Set || !isRelPathInScannedRegion(afterMap, canonicalRel))) {
      post = inspectSingleWorkspaceFile(workspaceDir, canonicalRel);
    }

    const baselineUnreadable = isPathInUnreadable(baseline, canonicalRel);
    const afterUnreadable = isPathInUnreadable(afterMap, canonicalRel);

    if (!pre && post) {
      if (baselineUnreadable) {
        changedEntries.push({
          relPath: canonicalRel,
          status: 'unknown',
          pre: null,
          post,
          preStateUnknown: true,
          unreadableFailure: true
        });
        continue;
      }
      const wasInScannedBaseline = isRelPathInScannedRegion(baseline, canonicalRel);
      if (!wasInScannedBaseline) {
        // #07: File lies in the unscanned tail of baseline ("unknown" pre-turn state)!
        const explicitlyClaimedByThisTurn =
          hasRelPathInSet(allowedRelPaths, canonicalRel) ||
          hasRelPathInSet(claimedRelPaths, canonicalRel);
        const modifiedBeforeBaseline =
          typeof baseline._scanStartedAt === 'number' &&
          post.mtimeMs < baseline._scanStartedAt - 5 &&
          post.ctimeMs < baseline._scanStartedAt - 5;

        if (!explicitlyClaimedByThisTurn && modifiedBeforeBaseline) {
          // Provably untouched pre-existing file shifted into scan window after an earlier file was deleted!
          continue;
        }
        // Never misclassify a file outside the baseline scan window as `added` + reversible:
        // editing a pre-existing file beyond `maxFiles` must never let revert unlink the user's original file!
        changedEntries.push({
          relPath: canonicalRel,
          status: 'unknown',
          pre: null,
          post,
          preStateUnknown: true
        });
      } else {
        changedEntries.push({ relPath: canonicalRel, status: 'added', pre: null, post, preStateUnknown: false });
      }
    } else if (pre && !post) {
      if (afterUnreadable) {
        changedEntries.push({
          relPath: canonicalRel,
          status: 'unknown',
          pre,
          post: null,
          preStateUnknown: true,
          unreadableFailure: true
        });
      } else {
        changedEntries.push({ relPath: canonicalRel, status: 'deleted', pre, post: null, preStateUnknown: false });
      }
    } else if (!pre && !post && (baselineUnreadable || afterUnreadable)) {
      changedEntries.push({
        relPath: canonicalRel,
        status: 'unknown',
        pre: null,
        post: null,
        preStateUnknown: true,
        unreadableFailure: true
      });
    } else if (pre && post && pre.sha1 !== post.sha1) {
      changedEntries.push({ relPath: canonicalRel, status: 'modified', pre, post, preStateUnknown: false });
    }
  }

  if (!changedEntries.length) return null;

  changedEntries.sort((a, b) => a.relPath.localeCompare(b.relPath, 'zh-CN'));

  const snapshotId = `snap-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const snapDir = path.join(dataDir, 'snapshots');
  fs.mkdirSync(snapDir, { recursive: true });

  let totalAdded = 0;
  let totalRemoved = 0;
  const fullFilesRecord = [];
  const compactFilesSummary = [];

  for (const item of changedEntries) {
    const isBinary = Boolean(item.pre?.isBinary || item.post?.isBinary);
    const hasStrictOwner =
      hasRelPathInSet(allowedRelPaths, item.relPath) ||
      hasRelPathInSet(claimedRelPaths, item.relPath);
    const unattributedConcurrent = Boolean(concurrentSharedWs && !hasStrictOwner);

    const rawCanRevert = Boolean(
      !item.preStateUnknown &&
        !unattributedConcurrent &&
        ((item.status === 'added' && !item.post?.tooLarge) ||
          (item.status === 'deleted' && item.pre?.buf) ||
          (item.status === 'modified' && item.pre?.buf))
    );

    let irreversibleReason = '';
    if (!rawCanRevert) {
      if (item.unreadableFailure) {
        irreversibleReason = '扫描工作区时存在瞬态读取失败（文件被占用或无权访问），前置状态未知，禁止自动回滚删除';
      } else if (item.preStateUnknown) {
        irreversibleReason = '位于大目录扫描上限外的未知区域，禁止自动回滚删除';
      } else if (unattributedConcurrent) {
        irreversibleReason = '多成员并发期间未唯一归属至当前成员，已禁止一键连带撤销';
      } else if (item.pre?.tooLarge || item.post?.tooLarge) {
        irreversibleReason = '文件体积超出快照内存缓冲上限，未保存原内容副本';
      } else {
        irreversibleReason = '不支持自动回滚';
      }
    }

    let added = 0;
    let removed = 0;
    let hunks = [];

    if (!isBinary && !item.preStateUnknown && (item.pre?.buf || item.post?.buf)) {
      const beforeStr = item.pre?.buf ? item.pre.buf.toString('utf8') : '';
      const afterStr = item.post?.buf ? item.post.buf.toString('utf8') : '';
      const diffRes = computeLineDiff(beforeStr, afterStr);
      added = diffRes.added;
      removed = diffRes.removed;
      hunks = diffRes.hunks;
      totalAdded += added;
      totalRemoved += removed;
    }

    fullFilesRecord.push({
      relPath: item.relPath,
      status: item.status, // 'added' | 'modified' | 'deleted' | 'unknown'
      isBinary,
      reversible: rawCanRevert,
      itemReverted: false,
      unattributedConcurrent,
      preStateUnknown: Boolean(item.preStateUnknown),
      irreversibleReason: irreversibleReason || undefined,
      added,
      removed,
      beforeSha1: item.pre?.sha1 || null,
      afterSha1: item.post?.sha1 || null,
      beforeBase64: rawCanRevert && item.pre?.buf ? item.pre.buf.toString('base64') : null,
      hunks
    });

    compactFilesSummary.push({
      relPath: item.relPath,
      status: item.status,
      isBinary,
      reversible: rawCanRevert,
      itemReverted: false,
      unattributedConcurrent,
      preStateUnknown: Boolean(item.preStateUnknown),
      irreversibleReason: irreversibleReason || undefined,
      added,
      removed
    });
  }

  let workspaceRealDir = path.resolve(workspaceDir);
  try {
    workspaceRealDir = realpathNativeSafe(workspaceDir);
  } catch (_) {}

  const snapPayload = {
    snapshotId,
    chatId,
    messageId,
    agentName,
    workspaceDir: path.resolve(workspaceDir),
    workspaceRealDir,
    preExistingDirs: baseline._existingDirs ? [...baseline._existingDirs] : [],
    baselineTruncated: Boolean(baseline._truncated),
    afterTruncated: Boolean(afterMap._truncated),
    createdAt: Date.now(),
    reverted: false,
    partiallyReverted: false,
    totalAdded,
    totalRemoved,
    files: fullFilesRecord
  };

  fs.writeFileSync(path.join(snapDir, `${snapshotId}.json`), JSON.stringify(snapPayload), 'utf8');
  pruneOldSnapshots(snapDir);

  return {
    snapshotId,
    totalAdded,
    totalRemoved,
    reverted: false,
    partiallyReverted: false,
    files: compactFilesSummary
  };
}

function readSnapshotDetail(dataDir, snapshotId) {
  const safeId = String(snapshotId || '').trim();
  if (!/^snap-[A-Za-z0-9_-]+$/.test(safeId)) {
    throw new Error('非法的快照标识');
  }
  const snapFile = path.join(dataDir, 'snapshots', `${safeId}.json`);
  if (!fs.existsSync(snapFile)) {
    throw new Error('该历史变更快照已过期清理或不存在');
  }
  return { snapFile, data: JSON.parse(fs.readFileSync(snapFile, 'utf8')) };
}

function writeSnapshotAtomically(snapFile, data) {
  const tmpFile = `${snapFile}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString('hex')}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(data), 'utf8');
  fs.renameSync(tmpFile, snapFile);
}

function pruneEmptyParentsUpToRoot(filePath, realRoot, preExistingDirSet = null) {
  const normRoot = (process.platform === 'win32' ? path.resolve(realRoot).toLowerCase() : path.resolve(realRoot)).replace(
    /[\\/]+$/,
    ''
  );
  let dir = path.dirname(path.resolve(filePath));
  while (true) {
    const normDir = (process.platform === 'win32' ? dir.toLowerCase() : dir).replace(/[\\/]+$/, '');
    if (!normDir || normDir === normRoot || !normDir.startsWith(normRoot + path.sep)) break;
    const relDir = path.relative(realRoot, dir).replace(/\\/g, '/');
    const relDirKey = process.platform === 'win32' ? relDir.toLowerCase() : relDir;
    if (preExistingDirSet && (preExistingDirSet.has(relDir) || preExistingDirSet.has(relDirKey))) {
      break;
    }
    try {
      const entries = fs.readdirSync(dir);
      if (entries.length === 0) {
        fs.rmdirSync(dir);
        const parent = path.dirname(dir);
        if (parent === dir) break;
        dir = parent;
      } else {
        break;
      }
    } catch (_) {
      break;
    }
  }
}

function formatSnapshotDiffForPrompt(dataDir, snapshotId, { expectedChatId = '', expectedWorkspaceDir = '', maxChars = 12000 } = {}) {
  try {
    const { data } = readSnapshotDetail(dataDir, snapshotId);
    if (!data || !Array.isArray(data.files) || !data.files.length) return '';
    if (expectedChatId && data.chatId && data.chatId !== expectedChatId) return '';
    if (expectedWorkspaceDir && data.workspaceDir) {
      const normA = process.platform === 'win32' ? path.resolve(data.workspaceDir).toLowerCase() : path.resolve(data.workspaceDir);
      const normB = process.platform === 'win32' ? path.resolve(expectedWorkspaceDir).toLowerCase() : path.resolve(expectedWorkspaceDir);
      if (normA !== normB) return '';
    }
    const safeFiles = data.files.filter(f => f && f.relPath && !isBlockedSensitiveRelPath(f.relPath));
    if (!safeFiles.length) return '';
    const statusList = safeFiles.map(f => `${f.status.toUpperCase()} ${f.relPath} (+${f.added || 0}/-${f.removed || 0})`).join('\n');
    const diffBlocks = [];
    let used = 0;
    for (const f of safeFiles) {
      if (f.isBinary || !Array.isArray(f.hunks) || !f.hunks.length) continue;
      const lines = [`--- a/${f.relPath}`, `+++ b/${f.relPath}`];
      for (const h of f.hunks) {
        lines.push('@@');
        for (const ln of h.lines || []) {
          const sign = ln.t === 'add' ? '+' : ln.t === 'del' ? '-' : ' ';
          lines.push(`${sign}${ln.v}`);
        }
      }
      const chunk = lines.join('\n');
      if (used + chunk.length > maxChars) {
        diffBlocks.push(chunk.slice(0, Math.max(200, maxChars - used)) + '\n... [快照 Diff 已达长度上限截断]');
        break;
      }
      used += chunk.length;
      diffBlocks.push(chunk);
    }
    return (
      `### 本轮工作区实际文件变更 (${data.files.length} 个文件, +${data.totalAdded || 0} / -${data.totalRemoved || 0})\n` +
      `\`\`\`\n${statusList}\n\`\`\`\n` +
      (diffBlocks.length ? `### 逐行代码差异 (Snapshot Diff)\n\`\`\`diff\n${diffBlocks.join('\n\n')}\n\`\`\`` : '')
    );
  } catch (_) {
    return '';
  }
}

function revertTurnSnapshot({
  dataDir,
  snapshotId,
  expectedWorkspaceDir,
  expectedChatId = '',
  expectedMessageId = '',
  force = false
}) {
  if (force !== false && force !== true) {
    throw new Error('force 参数必须为布尔值');
  }
  if (!expectedWorkspaceDir || typeof expectedWorkspaceDir !== 'string' || !expectedWorkspaceDir.trim()) {
    throw new Error('缺少明确的目标工作区上下文，已拒绝执行回滚');
  }
  const { snapFile, data } = readSnapshotDetail(dataDir, snapshotId);
  if (data.reverted) {
    throw new Error('该轮变更快照已经回滚过了，无需重复操作');
  }
  if (data.chatId && expectedChatId && data.chatId !== expectedChatId) {
    throw new Error('快照归属会话与当前请求会话不匹配，已拒绝跨会话回滚');
  }
  if (data.messageId && expectedMessageId && data.messageId !== expectedMessageId) {
    throw new Error('快照归属消息与当前请求消息不匹配，已拒绝回滚');
  }
  const wsDir = data.workspaceDir;
  if (!wsDir || !fs.existsSync(wsDir) || !fs.existsSync(expectedWorkspaceDir)) {
    throw new Error('目标工作区目录不存在，已拒绝回滚');
  }
  const realRoot = fs.realpathSync(wsDir);
  const realExpected = fs.realpathSync(expectedWorkspaceDir);
  const recordedReal = data.workspaceRealDir || realRoot;
  const normCmp = p => (process.platform === 'win32' ? path.resolve(p).toLowerCase() : path.resolve(p));
  if (normCmp(realRoot) !== normCmp(realExpected) || normCmp(recordedReal) !== normCmp(realExpected)) {
    throw new Error('当前会话工作区已切换或目录重映射，与快照创建时的工作区不一致，已阻止跨目录回滚');
  }

  const hasKnownDirManifest = Array.isArray(data.preExistingDirs) && !data.baselineTruncated;
  const preExistingDirSet = hasKnownDirManifest
    ? new Set(data.preExistingDirs.map(d => (process.platform === 'win32' ? String(d).toLowerCase() : String(d))))
    : null;
  const allFiles = Array.isArray(data.files) ? data.files : [];
  const reversibleFiles = allFiles.filter(f => f.reversible);
  const skippedFiles = allFiles
    .filter(f => !f.reversible)
    .map(f => ({ relPath: f.relPath, reason: f.irreversibleReason || '不支持自动还原' }));

  if (!reversibleFiles.length) {
    const reasons = skippedFiles.map(s => `${s.relPath}（${s.reason}）`).slice(0, 3).join('；');
    throw new Error(
      reasons
        ? `该次变更无可自动一键回滚的文件：${reasons}`
        : '该次变更无可自动回滚的常规文本/小型文件'
    );
  }

  // Reconcile crash-recovery state in memory only (zero filesystem side effects before conflict check!)
  let reconciledAny = false;
  const dirsToPruneAfterCheck = [];
  for (const f of reversibleFiles) {
    if (f.itemReverted) continue;
    const { fullPath } = resolveSafeWorkspacePath(wsDir, f.relPath, { allowRoot: false, forWrite: true });
    if (f.status === 'added') {
      if (!fs.existsSync(fullPath)) {
        if (hasKnownDirManifest) {
          dirsToPruneAfterCheck.push(fullPath);
        }
        f.itemReverted = true;
        reconciledAny = true;
      }
    } else if ((f.status === 'modified' || f.status === 'deleted') && typeof f.beforeBase64 === 'string') {
      if (fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
        const curSha1 = computeFileSha1Sync(fullPath);
        const targetBuf = Buffer.from(f.beforeBase64, 'base64');
        if (curSha1 === (f.beforeSha1 || sha1Buffer(targetBuf))) {
          f.itemReverted = true;
          reconciledAny = true;
        }
      }
    }
  }

  const pendingFiles = reversibleFiles.filter(f => !f.itemReverted);
  if (!pendingFiles.length) {
    for (const pFull of dirsToPruneAfterCheck) {
      pruneEmptyParentsUpToRoot(pFull, realRoot, preExistingDirSet);
    }
    if (data.partiallyReverted && skippedFiles.length > 0) {
      throw new Error(
        `可自动回滚的文件均已还原，剩余 ${skippedFiles.length} 个文件无法自动还原（${skippedFiles
          .map(s => s.relPath)
          .slice(0, 3)
          .join('、')}）`
      );
    }
    const fullyDone = allFiles.every(f => f.reversible && f.itemReverted);
    data.reverted = fullyDone;
    data.partiallyReverted = !fullyDone && reversibleFiles.some(f => f.itemReverted);
    data.revertedAt = Date.now();
    writeSnapshotAtomically(snapFile, data);
    return {
      ok: true,
      conflict: false,
      fullyReverted: data.reverted,
      partiallyReverted: data.partiallyReverted,
      restoredFiles: reversibleFiles.map(f => f.relPath),
      skippedFiles
    };
  }

  // Check if any remaining pending file was modified again AFTER this turn (conflict detection using unified streaming SHA-1! #14)
  const conflicts = [];
  if (!force) {
    for (const f of pendingFiles) {
      const { fullPath } = resolveSafeWorkspacePath(wsDir, f.relPath, { allowRoot: false, forWrite: true });
      if (f.status === 'deleted') {
        if (fs.existsSync(fullPath)) {
          conflicts.push(f.relPath);
        }
      } else {
        if (!fs.existsSync(fullPath) || !fs.statSync(fullPath).isFile()) {
          conflicts.push(f.relPath);
        } else {
          const curSha1 = computeFileSha1Sync(fullPath);
          if (curSha1 !== f.afterSha1) {
            conflicts.push(f.relPath);
          }
        }
      }
    }
    if (conflicts.length > 0) {
      return {
        ok: false,
        conflict: true,
        conflictFiles: conflicts
      };
    }
  }

  for (const pFull of dirsToPruneAfterCheck) {
    pruneEmptyParentsUpToRoot(pFull, realRoot, preExistingDirSet);
  }

  const restoredFiles = [];
  try {
    for (const f of pendingFiles) {
      const { fullPath } = resolveSafeWorkspacePath(wsDir, f.relPath, { allowRoot: false, forWrite: true });
      if (f.status === 'added') {
        if (fs.existsSync(fullPath) && fs.statSync(fullPath).isFile()) {
          fs.unlinkSync(fullPath);
          if (hasKnownDirManifest) {
            pruneEmptyParentsUpToRoot(fullPath, realRoot, preExistingDirSet);
          }
        }
        f.itemReverted = true;
        restoredFiles.push(f.relPath);
      } else if (f.status === 'modified' || f.status === 'deleted') {
        if (typeof f.beforeBase64 === 'string') {
          fs.mkdirSync(path.dirname(fullPath), { recursive: true });
          fs.writeFileSync(fullPath, Buffer.from(f.beforeBase64, 'base64'));
          f.itemReverted = true;
          restoredFiles.push(f.relPath);
        }
      }
    }
    const allReversibleDone = reversibleFiles.every(f => f.itemReverted);
    const fullyReverted = allReversibleDone && skippedFiles.length === 0;
    data.reverted = fullyReverted;
    data.partiallyReverted = !fullyReverted && reversibleFiles.some(f => f.itemReverted);
    if (fullyReverted || data.partiallyReverted) data.revertedAt = Date.now();
  } finally {
    try {
      writeSnapshotAtomically(snapFile, data);
    } catch (_) {}
  }

  return {
    ok: true,
    conflict: false,
    fullyReverted: Boolean(data.reverted),
    partiallyReverted: Boolean(data.partiallyReverted),
    restoredFiles,
    skippedFiles
  };
}

module.exports = {
  computeFileSha1Sync,
  scanWorkspaceState,
  finalizeTurnSnapshot,
  readSnapshotDetail,
  formatSnapshotDiffForPrompt,
  revertTurnSnapshot
};
