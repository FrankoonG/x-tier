/* ===========================================================================
 * FLAG
 *
 * A small national flag as inline SVG, for language pickers. Drawn rather
 * than taken from emoji: Windows renders flag emoji as two letters. The flag
 * is decorative; whatever it sits beside must carry the language's name.
 * ======================================================================== */
import clsx from 'clsx';
import type { SVGAttributes } from 'react';
import './Flag.css';

export type FlagCode = 'cn' | 'kr' | 'gb' | 'us';

export interface FlagProps extends SVGAttributes<SVGSVGElement> {
  code: FlagCode;
  /** Height in px; the width follows the flag's 3:2 frame. */
  size?: number;
}

/** A five-pointed star centred on (cx, cy), radius r, rotated by `rotate` degrees. */
function star(cx: number, cy: number, r: number, rotate = 0): string {
  const points: string[] = [];
  for (let i = 0; i < 10; i++) {
    const radius = i % 2 === 0 ? r : r * 0.382;
    const angle = ((-90 + rotate + i * 36) * Math.PI) / 180;
    points.push(`${(cx + radius * Math.cos(angle)).toFixed(2)},${(cy + radius * Math.sin(angle)).toFixed(2)}`);
  }
  return points.join(' ');
}

/** Rotation that points a small star's tip at the large star's centre. */
const towards = (x: number, y: number) => (Math.atan2(5 - y, 5 - x) * 180) / Math.PI + 90;

function body(code: FlagCode) {
  switch (code) {
    case 'cn':
      return (
        <>
          <rect width="30" height="20" fill="#de2910" />
          <polygon points={star(5, 5, 3)} fill="#ffde00" />
          {[[10, 2], [12, 4], [12, 7], [10, 9]].map(([x, y]) => (
            <polygon key={`${x}-${y}`} points={star(x!, y!, 1, towards(x!, y!))} fill="#ffde00" />
          ))}
        </>
      );
    case 'kr':
      return (
        <>
          <rect width="30" height="20" fill="#fff" />
          <g transform="translate(15 10) rotate(33.7)">
            <path d="M-5 0a5 5 0 0 1 10 0a2.5 2.5 0 0 1-5 0a2.5 2.5 0 0 0-5 0" fill="#cd2e3a" />
            <path d="M-5 0a5 5 0 0 0 10 0a2.5 2.5 0 0 0-5 0a2.5 2.5 0 0 1-5 0" fill="#0047a0" />
          </g>
          <g fill="#000">
            <g transform="translate(15 10) rotate(-56.3) translate(0 -8.5)"><rect x="-2.5" y="-1.6" width="5" height="0.7" /><rect x="-2.5" y="-0.35" width="5" height="0.7" /><rect x="-2.5" y="0.9" width="5" height="0.7" /></g>
            <g transform="translate(15 10) rotate(56.3) translate(0 -8.5)"><rect x="-2.5" y="-1.6" width="5" height="0.7" /><rect x="-2.5" y="-0.35" width="2.2" height="0.7" /><rect x="0.3" y="-0.35" width="2.2" height="0.7" /><rect x="-2.5" y="0.9" width="5" height="0.7" /></g>
            <g transform="translate(15 10) rotate(123.7) translate(0 -8.5)"><rect x="-2.5" y="-1.6" width="2.2" height="0.7" /><rect x="0.3" y="-1.6" width="2.2" height="0.7" /><rect x="-2.5" y="-0.35" width="5" height="0.7" /><rect x="-2.5" y="0.9" width="2.2" height="0.7" /><rect x="0.3" y="0.9" width="2.2" height="0.7" /></g>
            <g transform="translate(15 10) rotate(-123.7) translate(0 -8.5)"><rect x="-2.5" y="-1.6" width="2.2" height="0.7" /><rect x="0.3" y="-1.6" width="2.2" height="0.7" /><rect x="-2.5" y="-0.35" width="2.2" height="0.7" /><rect x="0.3" y="-0.35" width="2.2" height="0.7" /><rect x="-2.5" y="0.9" width="2.2" height="0.7" /><rect x="0.3" y="0.9" width="2.2" height="0.7" /></g>
          </g>
        </>
      );
    case 'gb':
      return (
        <>
          <rect width="30" height="20" fill="#012169" />
          <path d="M0 0l30 20M30 0L0 20" stroke="#fff" strokeWidth="4" />
          <path d="M0 0l30 20M30 0L0 20" stroke="#c8102e" strokeWidth="1.4" />
          <path d="M15 0v20M0 10h30" stroke="#fff" strokeWidth="6" />
          <path d="M15 0v20M0 10h30" stroke="#c8102e" strokeWidth="3.4" />
        </>
      );
    case 'us':
      return (
        <>
          <rect width="30" height="20" fill="#fff" />
          {Array.from({ length: 7 }, (_, i) => <rect key={i} y={(i * 20) / 6.5} width="30" height={20 / 13} fill="#b22234" />)}
          <rect width="12" height={(20 * 7) / 13} fill="#3c3b6e" />
        </>
      );
  }
}

export function Flag({ code, size = 14, className, ...rest }: FlagProps) {
  return (
    <svg
      {...rest}
      viewBox="0 0 30 20"
      width={(size * 3) / 2}
      height={size}
      aria-hidden="true"
      focusable="false"
      data-stratum="flag"
      className={clsx('stratum-flag', className)}
    >
      {body(code)}
    </svg>
  );
}
