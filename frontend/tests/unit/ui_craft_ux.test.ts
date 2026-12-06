import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  filterPaletteItems,
  getRecentCommandIds,
  recordRecentCommandId,
  type CommandPaletteItem,
} from '../../src/features/command/palette';
import { copyTextSafe } from '../../src/utils/escape';
import { highlightCode } from '../../src/utils/highlight';
import { renderRichText } from '../../src/utils/markdown';
import {
  cycleThemePreference,
  getDensityPreference,
  getThemePreference,
  initThemePreference,
  setDensityPreference,
  setThemePreference,
} from '../../src/utils/theme';

describe('Stayy V2.1 UI Craft & UX Upgrades', () => {
  beforeEach(() => {
    localStorage.clear();
    document.head.innerHTML = '<meta name="theme-color" content="#000000" />';
    document.body.innerHTML = '';
    delete document.documentElement.dataset.theme;
    delete document.documentElement.dataset.resolvedTheme;
    delete document.documentElement.dataset.density;
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('persists and resolves 4-mode theme preference and 3-tier reading density with theme-color sync', () => {
    initThemePreference();
    expect(getThemePreference()).toBe('obsidian');
    expect(document.documentElement.dataset.resolvedTheme).toBe('obsidian');
    expect(document.querySelector('meta[name="theme-color"]')?.getAttribute('content')).toBe('#090a0d');
    expect(getDensityPreference()).toBe('standard');

    expect(setThemePreference('light')).toBe('light');
    expect(getThemePreference()).toBe('light');
    expect(document.documentElement.dataset.theme).toBe('light');
    expect(document.documentElement.dataset.resolvedTheme).toBe('light');
    expect(document.querySelector('meta[name="theme-color"]')?.getAttribute('content')).toBe('#f5f6f8');

    expect(setThemePreference('oled')).toBe('oled');
    expect(document.querySelector('meta[name="theme-color"]')?.getAttribute('content')).toBe('#000000');

    setDensityPreference('relaxed');
    expect(getDensityPreference()).toBe('relaxed');
    expect(document.documentElement.dataset.density).toBe('relaxed');

    setThemePreference('auto');
    expect(getThemePreference()).toBe('auto');

    const cycled = cycleThemePreference();
    expect(cycled.mode).toBe('obsidian');
  });

  it('highlights closed code blocks with syntax tokens while preserving exact textContent & XSS escaping', () => {
    const sample = `def greet(name):\n    # hello\n    if name:\n        return "hi <script>alert(1)</script>"\n`;
    const html = renderRichText('```python\n' + sample + '```');
    expect(html).toContain('tok-keyword');
    expect(html).toContain('tok-comment');
    expect(html).toContain('tok-string');
    expect(html).not.toContain('<script>');

    const holder = document.createElement('div');
    holder.innerHTML = html;
    const codeEl = holder.querySelector('pre code');
    expect(codeEl?.textContent).toBe(sample.trim());

    const diffHtml = highlightCode('@@ -1,2 +1,2 @@\n-old\n+new', 'diff');
    expect(diffHtml).toContain('tok-keyword');
    expect(diffHtml).toContain('tok-meta');
    expect(diffHtml).toContain('tok-string');
  });

  it('preserves SVG icons inside icon-only copy buttons after copy feedback timeout', async () => {
    vi.useFakeTimers();
    const execMock = vi.fn().mockReturnValue(true);
    Object.defineProperty(document, 'execCommand', {
      configurable: true,
      writable: true,
      value: execMock,
    });

    const btn = document.createElement('button');
    btn.className = 'msg-act-btn copy-msg-btn';
    btn.innerHTML = '<svg data-testid="orig-copy-svg" width="13" height="13"><rect width="10" height="10"></rect></svg>';
    document.body.appendChild(btn);

    await copyTextSafe('copied text payload', btn, '已复制');
    expect(execMock).toHaveBeenCalledWith('copy');
    expect(btn.classList.contains('copied')).toBe(true);
    expect(btn.querySelector('svg')).not.toBeNull();
    expect(btn.querySelector('[data-testid="orig-copy-svg"]')).toBeNull();

    vi.advanceTimersByTime(1700);
    expect(btn.classList.contains('copied')).toBe(false);
    expect(btn.querySelector('[data-testid="orig-copy-svg"]')).not.toBeNull();
  });

  it('ranks Command Palette items by recent usage and keyword score', () => {
    const sampleCatalog: CommandPaletteItem[] = [
      { id: 'a', group: '快捷指令', title: '工作区与 Git 变更', subtitle: 'Diff', icon: 'git-branch', keywords: 'git diff', run: () => {} },
      { id: 'b', group: '快捷指令', title: '触控远程桌面', subtitle: 'Screen', icon: 'monitor', keywords: 'desk remote', run: () => {} },
      { id: 'c', group: '快捷指令', title: '设置与连接中心', subtitle: 'Theme', icon: 'sliders', keywords: 'settings', run: () => {} },
    ];

    recordRecentCommandId('c');
    expect(getRecentCommandIds()[0]).toBe('c');

    const emptyQueryOrder = filterPaletteItems('', sampleCatalog, getRecentCommandIds());
    expect(emptyQueryOrder[0].id).toBe('c');
    expect(emptyQueryOrder[0].group).toBe('最近使用');

    const gitMatches = filterPaletteItems('git', sampleCatalog, []);
    expect(gitMatches.length).toBe(1);
    expect(gitMatches[0].id).toBe('a');
  });
});
