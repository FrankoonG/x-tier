/* A QR code as SVG. Literal hex colours (not CSS variables) so browser
 * dark-mode extensions do not invert it into an unscannable code; the quiet
 * zone stays light in both themes for the same reason. */
import { useMemo } from 'react';
import qrcode from 'qrcode-generator';

export function QrCode({ value, size = 220, label }: { value: string; size?: number; label: string }) {
  const cells = useMemo(() => {
    const code = qrcode(0, 'M');
    code.addData(value, 'Byte');
    code.make();
    const count = code.getModuleCount();
    const dark: string[] = [];
    for (let row = 0; row < count; row++) {
      for (let col = 0; col < count; col++) {
        if (code.isDark(row, col)) dark.push(`M${col + 4} ${row + 4}h1v1h-1z`);
      }
    }
    return { count, path: dark.join('') };
  }, [value]);
  const box = cells.count + 8;
  return (
    <svg role="img" aria-label={label} width={size} height={size} viewBox={`0 0 ${box} ${box}`} shapeRendering="crispEdges"
      style={{ display: 'block', borderRadius: 'var(--stratum-radius-sm)' }}>
      <rect width={box} height={box} fill="#ffffff" />
      <path d={cells.path} fill="#111111" />
    </svg>
  );
}
