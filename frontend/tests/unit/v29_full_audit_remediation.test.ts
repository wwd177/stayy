import fs from 'node:fs';
import path from 'node:path';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { formatInlineMarkdown } from '../../src/utils/markdown';
import { highlightCode } from '../../src/utils/highlight';
import { renderHistoryBatch, prependOlderHistoryBatch } from '../../src/features/chat/history';
import { actions, state } from '../../src/state/store';

describe('Stayy V2.9 Full Audit Frontend Remediation', () => {
  beforeEach(() => {
    document.body.innerHTML = '<div id="chatScroll"><div id="emptyHero"></div></div>';
    state.renderedIds = new Set();
    state.renderedHistoryOrder = [];
    state.historyWindowStart = 0;
    state.hasMoreHistory = false;
    state.loadingOlderHistory = false;
    state.pendingLocalUserIds = new Set();
    state.mediaTicketCache = new Map();
    actions.syncAppChromeState = vi.fn();
    actions.scrollToBottom = vi.fn();
    actions.updateJumpButton = vi.fn();
    actions.renderHeroDeck = vi.fn();
  });

  it('FE-P1-01: protects bare URLs with */~ from inline formatting and strips NUL slot injection', () => {
    const withMarkers = formatInlineMarkdown('Visit https://example.com/~user/a~b and https://example.com/x**y**z');
    expect(withMarkers).toContain('href="https://example.com/~user/a~b"');
    expect(withMarkers).toContain('href="https://example.com/x**y**z"');
    expect(withMarkers).not.toContain('<del>');
    expect(withMarkers).not.toContain('<strong>');

    const withNul = formatInlineMarkdown('[ok](https://a.example) https://b.example/\x00C0\x00');
    expect(withNul).not.toContain('\x00');
    expect(withNul).not.toMatch(/href="[^"]*<a /);
  });

  it('FE-P2-01: highlightCode aligns all 8 token groups accurately (operators and punctuation)', () => {
    const html = highlightCode('const x = foo(1) + 2;', 'ts');
    expect(html).toContain('<span class="tok-keyword">const</span>');
    expect(html).toContain('<span class="tok-fn">foo</span>');
    expect(html).toContain('<span class="tok-op">=</span>');
    expect(html).toContain('<span class="tok-op">+</span>');
    expect(html).toContain('<span class="tok-punct">(</span>');
    expect(html).toContain('<span class="tok-punct">;</span>');
  });

  it('FE-P1-02 & FE-P2-04: destructive rebuild restores load-more metadata and prepend preserves duplicate IDs', () => {
    // Simulate previously expanded to index 0 (hasMoreHistory=false), then destructive tail rebuild arrives with window_start=50
    state.activeConvId = 'conv-v29-test-1';
    state.activeConvStore = 'cli';
    state.hasMoreHistory = false;
    state.historyWindowStart = 0;
    state.renderedHistoryOrder = ['u-local-mismatch'];

    renderHistoryBatch(
      [
        { id: 'srv-50', role: 'user', text: 'msg 50' },
        { id: 'srv-51', role: 'assistant', text: 'reply 51' },
      ],
      true,
      true,
      50,
      true
    );

    expect(state.historyWindowStart).toBe(50);
    expect(state.hasMoreHistory).toBe(true);
    expect(document.querySelector('#chatScroll .load-more-btn')).not.toBeNull();

    // Prepend older batch containing duplicate raw IDs must retain both messages
    prependOlderHistoryBatch(
      [
        { id: 'dup-id', role: 'user', text: 'older A' },
        { id: 'dup-id', role: 'assistant', text: 'older B' },
      ],
      48,
      true
    );
    const texts = Array.from(document.querySelectorAll('#chatScroll .msg-row')).map((el) => el.textContent || '');
    expect(texts.some((t) => t.includes('older A'))).toBe(true);
    expect(texts.some((t) => t.includes('older B'))).toBe(true);
  });

  it('FE-P0-02, FE-P1-10, FE-P0-01, FE-P0-03: CSS overflow, sheet scroll, zoom-hud guard, and V1 security invariants', () => {
    const stylesDir = path.resolve(__dirname, '../../src/styles');
    const navCss = fs.readFileSync(path.join(stylesDir, 'navigation.css'), 'utf8');
    const modalsCss = fs.readFileSync(path.join(stylesDir, 'modals.css'), 'utf8');
    expect(navCss).toMatch(/\.composer-outer\s*\{[^}]*overflow:\s*visible;/);
    expect(navCss).not.toMatch(/\.composer-outer\s*\{[^}]*overflow-x:\s*hidden;/);
    expect(modalsCss).toContain('#wsPickerModal .sheet');
    expect(modalsCss).toContain('overflow-y: auto');

    const desktopTs = fs.readFileSync(path.resolve(__dirname, '../../src/features/remote/desktop.ts'), 'utf8');
    expect(desktopTs).toContain("closest('.desk-zoom-hud')");

    const v1Html = fs.readFileSync(path.resolve(__dirname, '../../../src/stayy/static/index.html'), 'utf8');
    expect(v1Html).toContain('http-equiv="Content-Security-Policy"');
    expect(v1Html).toContain('sandbox=""');
    expect(v1Html).not.toContain('sandbox="allow-scripts"');
    expect(v1Html).toContain("closest('.desk-zoom-hud')");
    expect(v1Html).toContain('ext-img-gate');
  });
});
