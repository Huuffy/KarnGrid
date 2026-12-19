import { SkiaChart, SkiaRenderer } from '@wuba/react-native-echarts';
import { useEffect, useRef, useState } from 'react';
import { View, type LayoutChangeEvent } from 'react-native';

import { echarts, type EChartProps } from './echarts';

echarts.use([SkiaRenderer]);

/** Native renderer: ECharts on Skia via @wuba/react-native-echarts (dev build only). */
export default function EChart({ option, height, testID, label }: EChartProps) {
  const ref = useRef<unknown>(null);
  const chart = useRef<ReturnType<typeof echarts.init> | null>(null);
  const [width, setWidth] = useState(0);

  useEffect(() => {
    if (!ref.current || width === 0) return;
    const c = echarts.init(ref.current as HTMLElement, undefined, { renderer: 'svg', width, height });
    chart.current = c;
    return () => {
      c.dispose();
      chart.current = null;
    };
  }, [width, height]);

  useEffect(() => {
    chart.current?.setOption(option, { notMerge: true });
  }, [option, width]);

  return (
    <View
      testID={testID}
      accessibilityRole="image"
      accessibilityLabel={label}
      style={{ width: '100%', height }}
      onLayout={(e: LayoutChangeEvent) => setWidth(Math.round(e.nativeEvent.layout.width))}
    >
      <SkiaChart ref={ref} />
    </View>
  );
}
