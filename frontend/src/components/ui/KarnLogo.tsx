import Svg, { Circle, G, Path } from 'react-native-svg';

import { TILDE_PATH, WORDMARK_PATH, WORDMARK_VIEWBOX, WORDMARK_WIDTH } from './karnWordmark';

/**
 * Karñ brand (assets in frontend/assets/brand, built by tools/frontend/build_brand.py).
 *
 * Mark: the kavach (armour) as five ring segments, one per RLDC region, around Surya's disc (Karña is the
 * sun's son). One cycle of a sine wave crosses the disc: the 50 Hz grid pulse. In the wordmark the tilde of
 * the ñ is that same wave. The wordmark is outlined IBM Plex Sans SemiBold, so it needs no font at runtime.
 * Brand colours (never used as status colours): ink #000000, armour #B39432, sun #D4AF37 (black and gold).
 */
export const BRAND = { ink: '#000000', armour: '#B39432', sun: '#D4AF37' } as const;

function arc(cx: number, cy: number, r: number, a0: number, a1: number): string {
  const p = (a: number) => [cx + r * Math.cos(a), cy + r * Math.sin(a)];
  const [x0, y0] = p(a0);
  const [x1, y1] = p(a1);
  return `M ${x0.toFixed(2)} ${y0.toFixed(2)} A ${r} ${r} 0 0 1 ${x1.toFixed(2)} ${y1.toFixed(2)}`;
}

export function wave(x0: number, y: number, w: number, a: number): string {
  const q = w / 4;
  const k = 0.3642 * q * 2;
  return `M ${x0} ${y} C ${x0 + k} ${y - a} ${x0 + 2 * q - k} ${y - a} ${x0 + 2 * q} ${y} C ${x0 + 2 * q + k} ${y + a} ${x0 + w - k} ${y + a} ${x0 + w} ${y}`;
}

const SEGMENTS = Array.from({ length: 5 }, (_, i) => {
  const gap = 0.24;
  return arc(64, 64, 46, -Math.PI / 2 + (i * 2 * Math.PI) / 5 + gap / 2, -Math.PI / 2 + ((i + 1) * 2 * Math.PI) / 5 - gap / 2);
});

function MarkShapes({ armour, sun }: { armour: string; sun: string }) {
  return (
    <>
      {SEGMENTS.map((d, i) => (
        <Path key={i} d={d} stroke={armour} strokeWidth={10} fill="none" />
      ))}
      <Circle cx={64} cy={64} r={25} fill={sun} />
      <Path d={wave(43, 64, 42, 11)} stroke={BRAND.ink} strokeWidth={5} fill="none" strokeLinecap="round" />
    </>
  );
}

export function KarnMark({ size = 32, armour = BRAND.armour, sun = BRAND.sun }: { size?: number; armour?: string; sun?: string }) {
  return (
    <Svg width={size} height={size} viewBox="0 0 128 128" accessibilityLabel="Karñ">
      <MarkShapes armour={armour} sun={sun} />
    </Svg>
  );
}

/** Horizontal lockup: mark + outlined "Karñ". Pass the theme text colour so it works on dark and light. */
export function KarnLogo({ height = 32, textColor = '#E6EEF5', sun = BRAND.sun }: { height?: number; textColor?: string; sun?: string }) {
  return (
    <Svg width={(height * WORDMARK_WIDTH) / 100} height={height} viewBox={WORDMARK_VIEWBOX} accessibilityLabel="Karñ">
      <G transform="translate(0 -14) scale(0.9375)">
        <MarkShapes armour={textColor} sun={sun} />
      </G>
      <Path d={WORDMARK_PATH} fill={textColor} />
      <Path d={TILDE_PATH} stroke={sun} strokeWidth={6} fill="none" strokeLinecap="round" />
    </Svg>
  );
}
