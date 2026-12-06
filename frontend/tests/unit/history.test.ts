import { beforeEach, describe, expect, it } from 'vitest';
import { computeHistoryItemSig } from '../../src/features/chat/history';
import { canAutoReloadForSw } from '../../src/pwa/sw-lifecycle';
import { state } from '../../src/state/store';
import type { HistoryItem } from '../../src/types/protocol';

describe('history signatures & SW auto-reload guard', () => {
  beforeEach(() => {
    document.body.innerHTML = `
      <textarea id="msgInput"></textarea>
      <div id="deskModal"></div>
      <div id="canvasModal"></div>
      <div id="wsModal"></div>
      <div id="wsPickerModal"></div>
      <div id="authModal"></div>
      <div id="lightbox"></div>
    `;
    state.isStreaming = false;
    state.optimisticWaitRowId = '';
    state.pendingLocalUserIds.clear();
    state.pendingAttachments = [];
    state.activeUploads.clear();
    state.outboundQueue = [];
  });

  it('keeps computeHistoryItemSig identical across rotating media_ticket values while detecting content edits', () => {
    const itemA: HistoryItem = {
      id: 'msg-1',
      role: 'assistant',
      text: 'Result ready',
      model: 'gemini-pro',
      duration_sec: 1.5,
      steps: ['Read files'],
      attachments: [{ media_id: 'm1', name: 'a.png', size: 120, is_image: true, media_ticket: 't1' }],
      images: [{ media_id: 'm2', media_ticket: 't2' }],
      files: [{ media_id: 'm3', name: 'log.txt', size: 33, media_ticket: 't3' }],
    };
    const itemB: HistoryItem = {
      ...itemA,
      attachments: [{ media_id: 'm1', name: 'a.png', size: 120, is_image: true, media_ticket: 'rotated-t1' }],
      images: [{ media_id: 'm2', media_ticket: 'rotated-t2' }],
      files: [{ media_id: 'm3', name: 'log.txt', size: 33, media_ticket: 'rotated-t3' }],
    };
    expect(computeHistoryItemSig(itemA)).toBe(computeHistoryItemSig(itemB));
    expect(computeHistoryItemSig({ ...itemA, text: 'Edited' })).not.toBe(computeHistoryItemSig(itemA));
  });

  it('blocks SW auto-reload when a draft, focus, modal, queue, or stream is active', () => {
    expect(canAutoReloadForSw()).toBe(true);

    const inp = document.getElementById('msgInput') as HTMLTextAreaElement;
    inp.value = 'unsent draft';
    expect(canAutoReloadForSw()).toBe(false);
    inp.value = '';
    expect(canAutoReloadForSw()).toBe(true);

    inp.focus();
    expect(canAutoReloadForSw()).toBe(false);
    inp.blur();
    expect(canAutoReloadForSw()).toBe(true);

    state.isStreaming = true;
    expect(canAutoReloadForSw()).toBe(false);
    state.isStreaming = false;

    state.outboundQueue.push({ type: 'chat', text: 'queued' });
    expect(canAutoReloadForSw()).toBe(false);
    state.outboundQueue = [];

    document.getElementById('deskModal')!.classList.add('show');
    expect(canAutoReloadForSw()).toBe(false);
    document.getElementById('deskModal')!.classList.remove('show');
    expect(canAutoReloadForSw()).toBe(true);
  });
});
