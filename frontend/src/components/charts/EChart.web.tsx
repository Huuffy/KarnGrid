import { useEffect, useRef, type ComponentRef } from 'react';
import { View } from 'react-native';
import { CanvasRenderer } from 'echarts/renderers';

import { echarts, type EChartProps } from './echarts';

echarts.use([CanvasRenderer]);

/** Web renderer: plain ECharts 6 on a canvas, resized with its container. */
export default function EChart({ option, height, testID, label }: EChartProps) {
  const host = useRef<ComponentRef<typeof View>>(null);
  const chart = useRef<ReturnType<typeof echarts.init> | null>(null);

  useEffect(() => {
    const el = host.current as unknown as HTMLDivElement | null;
    if (!el) return;
    const c = echarts.init(el, undefined, { renderer: 'canvas' });
    chart.current = c;
    const ro = new ResizeObserver(() => c.resize());
    ro.observe(el);
    return () => {
      ro.disconnect();
      c.dispose();
      chart.current = null;
    };
  }, []);

  useEffect(() => {
    chart.current?.setOption(option, { notMerge: true, lazyUpdate: true });
  }, [option]);

  return (
    <View
      ref={host}
      testID={testID}
      role="img"
      aria-label={label}
      style={{ width: '100%', height }}
    />
  );
}
