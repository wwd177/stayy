import { beforeEach, describe, expect, it } from 'vitest';
import { state } from '../../src/state/store';
import { escapeHtml } from '../../src/utils/escape';
import {
  buildSandboxedCanvasDoc,
  formatInlineMarkdown,
  isPreviewableMarkup,
  isTableStartAt,
  renderMarkdownBlocks,
  renderRichText,
} from '../../src/utils/markdown';

describe('escape & markdown rendering', () => {
  beforeEach(() => {
    state.apiBase = 'https://host.example:8766';
    state.token = 'secret-session-token';
    state.mediaTicketCache.clear();
  });

  it('escapes all 5 HTML metacharacters without double-encoding safe text', () => {
    expect(escapeHtml(`<div class="x" data-k='1'>a & b</div>`)).toBe(
      '&lt;div class=&quot;x&quot; data-k=&#39;1&#39;&gt;a &amp; b&lt;/div&gt;'
    );
    expect(escapeHtml(null)).toBe('');
    expect(escapeHtml(undefined)).toBe('');
  });

  it('resolves /dl/ media tickets in priority order ticketMap > cache > query and never emits ?token=', () => {
    state.mediaTicketCache.set('m1', 'cached-t1');
    const ticketMap = new Map<string, string>([['m1', 'map-t1']]);

    const fromMap = formatInlineMarkdown(
      escapeHtml('![alt"1](/dl/m1?ticket=query-t1)'),
      ticketMap
    );
    expect(fromMap).toContain('data-media-id="m1"');
    expect(fromMap).toContain('src="https://host.example:8766/dl/m1?ticket=map-t1"');
    expect(fromMap).toContain('alt="alt&quot;1"');
    expect(fromMap).not.toContain('token=');
    expect(fromMap).not.toContain('secret-session-token');

    const fromCache = formatInlineMarkdown(escapeHtml('![cached](/dl/m1?ticket=query-t1)'), null);
    expect(fromCache).toContain('ticket=cached-t1');

    const fromQuery = formatInlineMarkdown(escapeHtml('![query](/dl/m2?ticket=query-t2)'), null);
    expect(fromQuery).toContain('ticket=query-t2');
  });

  it('safely escapes malicious media_id and alt attributes in markdown images', () => {
    const line = escapeHtml('![x" onerror="alert(1)](/dl/bad%22%3E%3Cimg)');
    const html = formatInlineMarkdown(line, null);
    expect(html).not.toContain('<img src="x');
    expect(html).toContain('alt="x&quot; onerror=&quot;alert(1)"');
    expect(html).toContain('data-media-id="bad&quot;&gt;&lt;img"');
    expect(html).not.toContain('?token=');
  });

  it('renders GFM tables, task lists, headings #{1,6}, inline code, and open streaming code fences', () => {
    expect(isTableStartAt(['| A | B |', '| --- | :--- |', '| 1 | 2 |'], 0)).toBe(true);
    expect(isTableStartAt(['plain line', '| --- | :--- |'], 0)).toBe(false);

    const blocks = renderMarkdownBlocks(
      [
        '### Heading Three',
        '###### Heading Six',
        '- [x] done item',
        '- [ ] open item',
        '| Col1 | Col2 |',
        '| --- | ---: |',
        '| `v1` | **ok** |',
      ].join('\n')
    );
    expect(blocks).toContain('<h3>Heading Three</h3>');
    expect(blocks).toContain('<h6>Heading Six</h6>');
    expect(blocks).toContain('<span class="md-task checked">✓</span>');
    expect(blocks).toContain('<span class="md-task"></span>');
    expect(blocks).toContain('<div class="table-wrap"><table><thead><tr><th>Col1</th><th>Col2</th></tr></thead>');
    expect(blocks).toContain('<td><code>v1</code></td><td><strong>ok</strong></td>');

    const streamingHtml = renderRichText('Intro line\n```python\nprint("hi")');
    expect(streamingHtml).toContain('<p>Intro line</p>');
    expect(streamingHtml).toContain('<div class="code-card is-streaming">');
    expect(streamingHtml).toContain('python · 生成中...');
    expect(streamingHtml).toContain('print(&quot;hi&quot;)');
  });

  it('detects previewable markup and strips dangerous tags while enforcing script-src none in canvas docs', () => {
    expect(isPreviewableMarkup('html', '<div>hello</div>')).toBe(true);
    expect(isPreviewableMarkup('svg', '<svg></svg>')).toBe(true);
    expect(isPreviewableMarkup('text', '<!DOCTYPE html><html></html>')).toBe(true);
    expect(isPreviewableMarkup('python', 'print(1)')).toBe(false);

    const doc = buildSandboxedCanvasDoc(
      '<!DOCTYPE html><html><head><base href="https://evil.example/"><meta http-equiv="refresh" content="0;url=https://evil.example"><script>window.pwn=1</script></head><body><h1>Safe</h1><script src="https://evil.example/a.js"></script></body></html>'
    );
    expect(doc.startsWith('<!DOCTYPE html>')).toBe(true);
    expect(doc).toContain("script-src 'none'");
    expect(doc).toContain("base-uri 'none'");
    expect(doc).toContain('<h1>Safe</h1>');
    expect(doc).not.toContain('<script');
    expect(doc).not.toContain('<base ');
    expect(doc).not.toContain('http-equiv="refresh"');

    const svgDoc = buildSandboxedCanvasDoc('<svg><script>alert(1)</script><circle r="5"/></svg>');
    expect(svgDoc).toContain('<circle r="5"></circle>');
    expect(svgDoc).not.toContain('<script');
  });
});
