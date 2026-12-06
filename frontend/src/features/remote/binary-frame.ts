import type { DesktopMonitor, DesktopTelemetry } from '../../types/protocol';

const STF1_MAGIC = 'STF1';

export interface BinaryDesktopFrameHeader {
  type: 'desktop_frame';
  binary?: boolean;
  ts: number;
  sent_ms?: number;
  cursor?: {
    screen_w?: number;
    screen_h?: number;
    x_ratio?: number;
    y_ratio?: number;
  };
  monitor_id?: string;
  monitor_device?: string;
  monitor_rect_sig?: string;
  topology_sig?: string;
  monitors?: DesktopMonitor[];
  fallback_used?: boolean;
  capture_ms?: number;
  stream_profile?: string;
  telemetry?: DesktopTelemetry;
}

export interface ParsedBinaryDesktopFrame {
  header: BinaryDesktopFrameHeader;
  jpegBlob: Blob;
}

/**
 * Decode an STF1 binary desktop frame:
 * 4-byte ASCII "STF1" + uint32 big-endian header length + UTF-8 JSON header + raw JPEG bytes.
 */
export function parseBinaryDesktopFrame(buffer: ArrayBuffer): ParsedBinaryDesktopFrame | null {
  if (!(buffer instanceof ArrayBuffer) || buffer.byteLength < 8) return null;
  const view = new DataView(buffer);
  const magic = String.fromCharCode(
    view.getUint8(0),
    view.getUint8(1),
    view.getUint8(2),
    view.getUint8(3)
  );
  if (magic !== STF1_MAGIC) return null;
  const headerLen = view.getUint32(4, false);
  if (headerLen <= 0 || 8 + headerLen > buffer.byteLength) return null;
  const headerSlice = buffer.slice(8, 8 + headerLen);
  const jsonText = new TextDecoder('utf-8').decode(headerSlice);
  let header: BinaryDesktopFrameHeader | null = null;
  try {
    header = JSON.parse(jsonText) as BinaryDesktopFrameHeader;
  } catch {
    return null;
  }
  if (!header || header.type !== 'desktop_frame') return null;
  const jpegSlice = buffer.slice(8 + headerLen);
  if (jpegSlice.byteLength <= 0) return null;
  return {
    header,
    jpegBlob: new Blob([jpegSlice], { type: 'image/jpeg' }),
  };
}

export function formatLatencyBadgeText(
  telemetry: DesktopTelemetry | null | undefined,
  profile = 'high'
): string {
  if (!telemetry) return '';
  const p50 = Math.round(
    telemetry.e2e_p50_ms && telemetry.e2e_p50_ms > 0
      ? telemetry.e2e_p50_ms
      : telemetry.capture_p50_ms || 0
  );
  const p95 = Math.round(
    telemetry.e2e_p95_ms && telemetry.e2e_p95_ms > 0
      ? telemetry.e2e_p95_ms
      : telemetry.capture_p95_ms || 0
  );
  const tier = String(profile || telemetry.adaptive_profile?.tier || 'high');
  return `P50 ${p50}ms · P95 ${p95}ms · ${tier}`;
}
